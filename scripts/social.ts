// Image shown wherever a link to the project is shared (docs/media/social-preview.png, 1280 × 640). It is drawn from
// docs/media/banner.svg, the only place where the name, the credit and the figures are written, and it carries the
// SHA-256 of the banner it was drawn from: tests/docs.test.ts refuses a preview older than its banner.
// Run by scripts/media.ts at the end of the screenshots; alone:  node scripts/social.ts   (Edge or Chrome needed)
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { crc32 } from 'node:zlib';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url))), W = 1280, H = 640;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export const BANNER = join(ROOT, 'docs', 'media', 'banner.svg'), MARK = 'Banner-SHA256';
export const browsers = () => [process.env.BROWSER, 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Google/Chrome/Application/chrome.exe', '/usr/bin/google-chrome', '/usr/bin/chromium', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean) as string[];
export const bannerHash = (svg = readFileSync(BANNER, 'utf8')) => createHash('sha256').update(svg.replace(/\r\n/g, '\n')).digest('hex');

// The banner is 1280 × 400: its canvas is extended above and below, so that the background runs to the edges
export function previewSvg(svg = readFileSync(BANNER, 'utf8')): string {
  const top = -(H - 400) / 2, swap = (from: string, to: string, times: number) => {
    const n = svg.split(from).length - 1;
    if (n !== times) throw new Error(`banner.svg: “${from}” found ${n} times instead of ${times} (layout changed: update scripts/social.ts)`);
    svg = svg.split(from).join(to);
  };
  swap('width="1280" height="400" viewBox="0 0 1280 400"', `width="${W}" height="${H}" viewBox="0 ${top} ${W} ${H}"`, 1);
  swap('<rect width="1280" height="400"', `<rect y="${top}" width="${W}" height="${H}"`, 3);
  return svg;
}
// PNG text chunk placed right after the header
export function withText(png: Buffer, key: string, value: string): Buffer {
  const body = Buffer.concat([Buffer.from('tEXt', 'latin1'), Buffer.from(`${key}\0${value}`, 'latin1')]), len = Buffer.alloc(4), crc = Buffer.alloc(4);
  len.writeUInt32BE(body.length - 4); crc.writeUInt32BE(crc32(body) >>> 0);
  return Buffer.concat([png.subarray(0, 33), len, body, crc, png.subarray(33)]);
}
/** Draws the preview with a browser page already driven (DevTools protocol). */
export async function socialPreview(c: any, out: string): Promise<number> {
  const svg = readFileSync(BANNER, 'utf8');
  await c.send('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: 1, mobile: false });
  await c.send('Page.navigate', { url: `data:text/html;base64,${Buffer.from(`<!doctype html><meta charset="utf-8"><style>html,body{margin:0;overflow:hidden}svg{display:block}</style>${previewSvg(svg)}`).toString('base64')}` });
  await sleep(700);
  const png = Buffer.from((await c.send('Page.captureScreenshot', { format: 'png', clip: { x: 0, y: 0, width: W, height: H, scale: 1 } })).data, 'base64');
  const marked = withText(png, MARK, bannerHash(svg));
  writeFileSync(out, marked);
  return marked.length;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { cdpTargets, Cdp } = await import(new URL('../src/external/cdp.ts', import.meta.url).href);
  const exe = browsers().find((b) => existsSync(b));
  if (!exe) throw new Error('Edge or Chrome not found (BROWSER variable)');
  const tmp = mkdtempSync(join(tmpdir(), 'opsis-social-')), port = 9800 + Math.floor(Math.random() * 190), out = join(ROOT, 'docs', 'media', 'social-preview.png');
  const br = spawn(exe, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--hide-scrollbars', `--user-data-dir=${tmp}`, `--remote-debugging-port=${port}`, 'about:blank'], { stdio: 'ignore' });
  let page: any;
  for (let i = 0; i < 60 && !page; i++) { await sleep(250); try { page = (await cdpTargets(port)).find((x: any) => x.type === 'page'); } catch { /* startup */ } }
  if (!page) { br.kill(); throw new Error('the browser did not answer within 15 s'); }
  const c = await Cdp.open(page.ws);
  await c.send('Page.enable');
  console.log('social-preview.png', Math.round(await socialPreview(c, out) / 1024), 'KiB');
  await c.send('Browser.close').catch(() => undefined);
  c.close(); br.kill();
  await sleep(500);
  try { rmSync(tmp, { recursive: true, force: true }); } catch { /* files still open */ }
  process.exit(0);
}
