// A web page as a real browser sees it: the installed Chrome, Edge, Brave or Chromium, without a window, in a
// throwaway profile. Its scripts run there (and only there); the exchanges come back as a HAR, with the final page.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Cdp, cdpTargets } from './cdp.ts';
import { HarRecorder } from './scenario.ts';
import { CATALOG, locate } from './catalog.ts';
import { cutText } from '../util/cut.ts';

const sleep = (ms: number, s?: AbortSignal) => new Promise<void>((r) => { const t = setTimeout(r, ms); s?.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true }); });
/** Browser of the computer that speaks the DevTools protocol. */
export function findBrowser(): string | null {
  if (process.env.BROWSER && existsSync(process.env.BROWSER)) return process.env.BROWSER;
  const e = CATALOG.find((x) => x.id === 'chrome'), l = e && locate(e); if (l) return l;
  const at = process.platform === 'win32' ? [process.env['ProgramFiles(x86)'], process.env.ProgramFiles, process.env.LOCALAPPDATA].filter(Boolean).flatMap((d) => ['Google/Chrome/Application/chrome.exe', 'Microsoft/Edge/Application/msedge.exe', 'BraveSoftware/Brave-Browser/Application/brave.exe', 'Chromium/Application/chrome.exe', 'Vivaldi/Application/vivaldi.exe'].map((x) => join(d!, x)))
    : process.platform === 'darwin' ? ['Google Chrome', 'Microsoft Edge', 'Brave Browser', 'Chromium'].map((n) => `/Applications/${n}.app/Contents/MacOS/${n}`) : ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'brave-browser'].flatMap((n) => [`/usr/bin/${n}`, `/usr/local/bin/${n}`, `/snap/bin/${n}`]);
  return at.find((p) => existsSync(p)) ?? null;
}
export interface Rendered { har: any; html: string; url: string; title: string; console: string[]; errors: string[]; browser: string; settled: boolean; cookies: any[]; storage: string[] }
export interface RenderOpts { seconds: number; agent?: string; signal?: AbortSignal; scroll?: boolean; bodyMax?: number; progress?: (what: string) => void }
/** Opens the address, waits for the network to calm down, scrolls to the bottom (what loads late), then closes everything. */
export async function render(url: string, o: RenderOpts): Promise<Rendered> {
  const exe = findBrowser(); if (!exe) throw new Error('no Chrome, Edge, Brave or Chromium found on this computer (BROWSER=path names one)');
  const dir = mkdtempSync(join(tmpdir(), 'opsis-web-')), p = spawn(exe, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-sync', '--disable-background-networking', '--disable-component-update', '--disable-default-apps', '--mute-audio', '--window-size=1366,900', `--user-data-dir=${dir}`, '--remote-debugging-port=0', ...(o.agent ? [`--user-agent=${o.agent}`] : []), 'about:blank'], { stdio: 'ignore', windowsHide: true });
  let c: Cdp | undefined, gone = false; p.on('exit', () => { gone = true; }); p.on('error', () => { gone = true; });
  const port = async (): Promise<number> => { for (let i = 0; i < 120 && !gone; i++) { try { const n = Number(readFileSync(join(dir, 'DevToolsActivePort'), 'utf8').split('\n')[0]); if (n) return n; } catch { /* starting */ } await sleep(250, o.signal); if (o.signal?.aborted) break; } throw new Error(gone ? 'the browser closed at once (already running with another policy, or not allowed to start)' : 'the browser did not open its DevTools port'); };
  try {
    const n = await port(), page = (await cdpTargets(n)).find((t) => t.type === 'page'); if (!page) throw new Error('the browser has no page');
    c = await Cdp.open(page.ws); const C = c, log: string[] = [], errors: string[] = [], rec = new HarRecorder(C, true, o.bodyMax ?? 64 << 20); let busy = 0, calm = Date.now(), loaded = false;
    C.on('Runtime.consoleAPICalled', (m) => { if (log.length < 500) log.push(`${m.type}: ${cutText(m.args.map((a: any) => a.value ?? a.description ?? a.type).join(' '), 1000)}`); }); C.on('Runtime.exceptionThrown', (m) => { if (errors.length < 200) errors.push(cutText(String(m.exceptionDetails.exception?.description ?? m.exceptionDetails.text), 1000)); });
    C.on('Page.loadEventFired', () => { loaded = true; calm = Date.now(); }); C.on('Page.javascriptDialogOpening', () => { void C.send('Page.handleJavaScriptDialog', { accept: false }).catch(() => undefined); });
    const open = new Set<string>(), done = (m: any): void => { if (open.delete(m.requestId)) { busy--; calm = Date.now(); } };
    C.on('Network.requestWillBeSent', (m) => { if (!open.has(m.requestId)) { open.add(m.requestId); busy++; } calm = Date.now(); }); C.on('Network.loadingFinished', done); C.on('Network.loadingFailed', done);
    await rec.start(); await C.send('Page.enable'); await C.send('Runtime.enable').catch(() => undefined); await C.send('Browser.setDownloadBehavior', { behavior: 'deny' }).catch(() => undefined);
    o.progress?.('loading in the browser');
    const r = await C.send('Page.navigate', { url }); if (r.errorText && !/ABORTED/.test(r.errorText)) throw new Error(`the browser could not open it: ${r.errorText}`);
    const end = Date.now() + o.seconds * 1000, ev = async (expression: string): Promise<any> => (await C.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, timeout: 10_000 }).catch(() => null))?.result?.value;
    const settle = async (quiet: number): Promise<boolean> => { while (Date.now() < end && !o.signal?.aborted && !gone) { if (loaded && Date.now() - calm > (busy <= 0 ? quiet : quiet * 4)) return true; await sleep(150, o.signal); } return false; };
    let settled = await settle(1000);
    if (o.scroll !== false && settled) { o.progress?.('scrolling'); await ev('(async () => { for (let y = 0, k = 0; k < 40; k++) { const h = document.documentElement.scrollHeight; if (y >= h) break; y += Math.max(400, innerHeight * 0.9); scrollTo(0, y); await new Promise((r) => setTimeout(r, 80)); } scrollTo(0, 0); })()'); calm = Date.now(); settled = await settle(700); }
    const html = String((await ev("'<!DOCTYPE html>\\n' + document.documentElement.outerHTML")) ?? ''), at = String((await ev('location.href')) ?? url), title = String((await ev('document.title')) ?? ''), storage = ((await ev('JSON.stringify([...Object.keys(localStorage).map((k) => "localStorage " + k), ...Object.keys(sessionStorage).map((k) => "sessionStorage " + k)])')) ?? '[]') as string;
    const cookies = (await C.send('Network.getAllCookies').catch(() => null))?.cookies ?? [];
    return { har: await rec.har(title), html, url: at, title, console: log, errors, browser: exe.split(/[\\/]/).pop()!, settled, cookies: cookies.map((k: any) => ({ name: k.name, domain: k.domain, secure: k.secure, http_only: k.httpOnly, same_site: k.sameSite ?? 'not set', expires: k.session || k.expires < 0 ? 'session' : new Date(k.expires * 1000).toISOString().slice(0, 10) })), storage: JSON.parse(storage) };
  } finally {
    if (c) { await c.send('Browser.close', {}, 3000).catch(() => undefined); c.close(); }
    for (let i = 0; i < 20 && !gone; i++) await sleep(100);
    if (!gone) p.kill();
    for (let i = 0; i < 10; i++) { try { rmSync(dir, { recursive: true, force: true }); break; } catch { await sleep(200); } }
  }
}
