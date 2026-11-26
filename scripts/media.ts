// Captures d'écran, animation et vidéo de présentation de Revelix, sur de vrais logiciels libres.
// Pilote la véritable interface web dans Edge ou Chrome sans fenêtre (protocole DevTools), lance les vraies commandes,
// masque tout chemin local dans les images, puis assemble une animation APNG (README) et une vidéo (MediaRecorder).
//   node scripts/media.ts --apk termux.apk --rust rollup.node --go esbuild [--out docs/media]
import { spawn, execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join, basename, resolve } from 'node:path';
import { deflateSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const { cdpTargets, Cdp } = await import(new URL('../src/external/cdp.ts', import.meta.url).href);
const { openArchive } = await import(new URL('../src/archive/archive.ts', import.meta.url).href);
const { loadProgram } = await import(new URL('../src/native/program.ts', import.meta.url).href);
const { readPng } = await import(new URL('../src/formats/image.ts', import.meta.url).href);

const arg = (k: string, d = '') => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const APK = resolve(arg('apk')), RUST = resolve(arg('rust')), GO = resolve(arg('go')), OUT = resolve(arg('out', join(ROOT, 'docs', 'media')));
for (const f of [APK, RUST, GO]) if (!existsSync(f)) { console.error('Fichier absent :', f); process.exit(2); }
mkdirSync(OUT, { recursive: true });
const TMP = mkdtempSync(join(tmpdir(), 'revelix-media-')), HOME = join(TMP, 'home'), W = 1600, H = 900;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
// Tout chemin local disparaît des images : seul le nom des fichiers reste
const SECRET = [TMP, ROOT, homedir(), tmpdir(), resolve(APK, '..'), resolve(RUST, '..'), resolve(GO, '..')].flatMap((p) => [p, p.replace(/\\/g, '/')]).sort((a, b) => b.length - a.length);
const clean = (s: string) => { for (const p of SECRET) s = s.split(p).join('…'); return s.replace(/…[\\/]/g, '').replace(/[A-Za-z]:[\\/]Users[\\/][^\\/\s]+/g, '~'); };

// Échantillons dérivés : la bibliothèque x86 et le code ARMv7 brut, tirés de l'APK
const apkData = readFileSync(APK), ar = openArchive(apkData, 'zip', basename(APK))!;
const ent = (p: string) => ar.entries.find((e: any) => e.path === p)!.read();
const LIB = join(TMP, 'libtermux.so'), RAW = join(TMP, 'dump.bin');
writeFileSync(LIB, ent('lib/x86/libtermux.so'));
{ const p = loadProgram(ent('lib/armeabi-v7a/libtermux.so'), {}); writeFileSync(RAW, Buffer.from(p.segs.find((s: any) => s.name === '.text').data)); }

// Interface : la vraie commande « revelix ui »
const port = 7300 + Math.floor(Math.random() * 600);
const ui = spawn(process.execPath, [join(ROOT, 'bin', 'revelix.mjs'), 'ui', '--no-open'], { env: { ...process.env, REVELIX_HOME: HOME, REVELIX_PORT: String(port) }, stdio: ['ignore', 'ignore', 'pipe'] });
let url = '';
ui.stderr.on('data', (d) => { const m = String(d).match(/https?:\/\/127\.0\.0\.1:\d+\/#\S+/); if (m) url = m[0]; });
for (let i = 0; i < 80 && !url; i++) await sleep(250);
if (!url) throw new Error('interface non démarrée');

// Navigateur sans fenêtre (profil jetable)
const browsers = [process.env.BROWSER, 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Google/Chrome/Application/chrome.exe', '/usr/bin/google-chrome', '/usr/bin/chromium', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean) as string[];
const exe = browsers.find((b) => existsSync(b));
if (!exe) throw new Error('Edge ou Chrome introuvable (variable BROWSER)');
const dport = 9400 + Math.floor(Math.random() * 400);
const br = spawn(exe, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--hide-scrollbars', `--user-data-dir=${join(TMP, 'browser')}`, `--remote-debugging-port=${dport}`, `--window-size=${W},${H}`, '--autoplay-policy=no-user-gesture-required', 'about:blank'], { stdio: 'ignore' });
let page: any;
for (let i = 0; i < 60 && !page; i++) { await sleep(250); try { page = (await cdpTargets(dport)).find((x: any) => x.type === 'page'); } catch { /* démarrage */ } }
const c = await Cdp.open(page.ws);
await c.send('Page.enable'); await c.send('Runtime.enable');
await c.send('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: 1, mobile: false });
const ev = async (js: string, ms = 120_000) => { const r = await c.send('Runtime.evaluate', { expression: js, awaitPromise: true, returnByValue: true }, ms); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value; };
const idle = async (extra = 900) => { for (let ok = 0, i = 0; ok < 3 && i < 400; i++) { await sleep(250); ok = (await ev('window.revelix?.idle?.() ?? false')) ? ok + 1 : 0; } await sleep(extra); };
const scrub = () => ev(`(() => { const S = ${JSON.stringify(SECRET)}; const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); for (let n; (n = w.nextNode());) { let t = n.nodeValue; for (const p of S) t = t.split(p).join('…'); t = t.replace(/[A-Za-z]:[\\\\/]Users[\\\\/][^\\\\/\\s]+/g, '~'); if (t !== n.nodeValue) n.nodeValue = t; } for (const e of document.querySelectorAll('[title]')) e.removeAttribute('title'); return true; })()`);
const shots: { name: string; png: Buffer; small: Buffer; caption: string; sub: string }[] = [];
const shot = async (name: string, caption: string, sub: string) => {
  await scrub();
  const big = Buffer.from((await c.send('Page.captureScreenshot', { format: 'png' })).data, 'base64');
  const small = Buffer.from((await c.send('Page.captureScreenshot', { format: 'png', clip: { x: 0, y: 0, width: W, height: H, scale: 0.75 } })).data, 'base64');
  writeFileSync(join(OUT, `${name}.png`), big); shots.push({ name, png: big, small, caption, sub }); console.log('capture', name);
};

// ---------- Scènes de l'interface ----------
await c.send('Page.navigate', { url }); await sleep(2500);
await ev(`(async () => { if (document.documentElement.dataset.theme !== 'dark') window.revelix.theme(); return true; })()`);
await ev(`window.revelix.openPath(${JSON.stringify(APK)})`); await idle(1500);
await shot('01-android', 'Open anything: Android, iOS, Windows, Linux, macOS, firmware', 'Termux APK: manifest, permissions, components, signatures');
const lib = await ev(`(async () => { const r = await window.revelix.call('unpack', { target: window.revelix.state.cur, action: 'open', path: 'lib/x86/libtermux.so' }); return r?.data?.id ?? r?.id ?? null; })()`);
if (lib) { await ev(`window.revelix.openTarget(${JSON.stringify(lib)})`); await idle(); }
await ev(`window.revelix.goAny('Java_com_termux_terminal_JNI_createSubprocess', 'c')`); await idle(2500);
await shot('02-pseudo-c', 'Readable C: exact JNI types, real strings, named calls', 'Ghidra decompiler embedded in WebAssembly, 180 processors');
await ev(`window.revelix.show('graph')`); await idle(1800);
await shot('03-graph', 'Control-flow and call graphs', 'Every function, every path');
await ev(`window.revelix.show('strings')`); await idle(1500);
await shot('04-strings', 'Strings with the code that uses them', 'URLs, paths, keys, formats, classified');
await ev(`window.revelix.openPath(${JSON.stringify(RUST)})`); await idle(2500);
// Fonction du projet de taille moyenne : assez de code pour montrer la traduction, lisible d'un coup d'œil
const rf = await ev(`(async () => { const r = await window.revelix.call('rust_functions', { target: window.revelix.state.cur, origin: 'projet', limit: 2000 }); const l = Array.isArray(r?.data) ? r.data : (r?.data?.fonctions ?? []); const ok = l.filter((x) => Number(x.taille) >= 180 && Number(x.taille) <= 700); ok.sort((a, b) => Number(b.taille) - Number(a.taille)); const row = ok[0] ?? l[0]; return row ? String(row.adresse) : null; })()`);
if (rf) { await ev(`window.revelix.goAny(${JSON.stringify(rf)}, 'rust')`); await idle(3500); }
await shot('05-rust', 'Rust decompiler: panics with file:line, &str, match, loops', 'Rollup native module for Windows (Rust, MIT)');
await ev(`window.revelix.openPath(${JSON.stringify(GO)})`); await idle(2500);
await ev(`window.revelix.show('t:go')`); await idle(2000);
await shot('06-go', 'Go binaries: version, modules, functions by package', 'esbuild (Go, MIT)');
await ev(`window.revelix.toolsView('flow', 'call_args')`); await idle(1200);
await shot('07-tools', '120 tools, one engine', 'MCP server for AI · command line · web interface');

// ---------- Vraies commandes, rendues comme dans un terminal ----------
const run = (args: string[]) => clean(execFileSync(process.execPath, [join(ROOT, 'bin', 'revelix.mjs'), ...args], { env: { ...process.env, REVELIX_HOME: HOME, NO_COLOR: '1' }, encoding: 'utf8', maxBuffer: 64 << 20 }).replace(/\x1b\[[0-9;]*m/g, ''));
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
const term = async (name: string, cmd: string, out: string, caption: string, sub: string, max = 30) => {
  const lines = out.replace(/\npreuve ev_\w+.*$/m, '').trimEnd().split('\n'), body = lines.slice(0, max).join('\n') + (lines.length > max ? '\n…' : '');
  const html = `<!doctype html><meta charset="utf-8"><style>body{margin:0;background:#0b1020;font:15px/1.5 Consolas,'Cascadia Mono',monospace;color:#d6e2ff;display:flex;align-items:center;justify-content:center;height:100vh}.w{width:1360px;background:#121a33;border-radius:12px;box-shadow:0 30px 80px #0008;overflow:hidden;border:1px solid #26335c}.t{background:#1a2445;padding:10px 14px;display:flex;gap:8px;align-items:center;color:#8da2d8;font:13px system-ui}.d{width:12px;height:12px;border-radius:50%}pre{margin:0;padding:18px 22px;white-space:pre-wrap;max-height:740px;overflow:hidden}.p{color:#7ee787}.c{color:#ffd580}</style><div class="w"><div class="t"><span class="d" style="background:#ff5f57"></span><span class="d" style="background:#febc2e"></span><span class="d" style="background:#28c840"></span>&nbsp; Terminal — revelix</div><pre><span class="p">$</span> <span class="c">${esc(cmd)}</span>\n${esc(body)}</pre></div>`;
  await c.send('Page.navigate', { url: 'data:text/html;base64,' + Buffer.from(html).toString('base64') }); await sleep(900);
  await shot(name, caption, sub);
};
await term('08-cli-open', 'revelix libtermux.so', run([LIB]), 'One command to start', 'Identity, architecture, protections and the next steps', 34);
await term('09-cli-call-args', 'revelix call_args libtermux.so __open_2', run(['call_args', LIB, '__open_2']), 'What does each call receive?', 'call_args reads the arguments at every call site');
await term('10-cli-cpu-guess', 'revelix cpu_guess dump.bin', run(['cpu_guess', RAW]), 'Raw firmware? Find the CPU', 'cpu_guess: 25 architectures, statistically checked');
await term('11-cli-mcp', 'claude mcp add revelix -- node bin/revelix.mjs mcp', 'Added stdio MCP server revelix\n\n> Ask your AI: "Open termux.apk, find the native methods and explain createSubprocess"\n\nrevelix · open → android view=jni → decompile → call_args\n  · 120 tools, 45 in the default profile + find_tools / call_tool\n  · every result carries an evidence id (ev_…) the AI can re-read\n  · nothing runs, nothing leaves your machine without permission', 'Built for AI agents (MCP)', 'Claude Code, Cursor, VS Code, Codex, Windsurf…');

// ---------- Animation APNG (README) ----------
function crc32(b: Buffer) { let c2 = ~0; for (const x of b) { c2 ^= x; for (let k = 0; k < 8; k++) c2 = (c2 >>> 1) ^ (0xedb88320 & -(c2 & 1)); } return ~c2 >>> 0; }
const chunk = (t: string, d: Buffer) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t, 'latin1'), d]); const cr = Buffer.alloc(4); cr.writeUInt32BE(crc32(td)); return Buffer.concat([l, td, cr]); };
function apng(frames: { rgba: Uint8Array; w: number; h: number }[], delayMs: number): Buffer {
  const { w, h } = frames[0], parts = [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])];
  const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = 8; ih[9] = 6; parts.push(chunk('IHDR', ih));
  const ac = Buffer.alloc(8); ac.writeUInt32BE(frames.length, 0); ac.writeUInt32BE(0, 4); parts.push(chunk('acTL', ac));
  let seq = 0;
  frames.forEach((f, i) => {
    const fc = Buffer.alloc(26); fc.writeUInt32BE(seq++, 0); fc.writeUInt32BE(w, 4); fc.writeUInt32BE(h, 8); fc.writeUInt32BE(0, 12); fc.writeUInt32BE(0, 16); fc.writeUInt16BE(delayMs, 20); fc.writeUInt16BE(1000, 22); fc[24] = 0; fc[25] = 0; parts.push(chunk('fcTL', fc));
    const raw = Buffer.alloc((w * 4 + 1) * h); for (let y = 0; y < h; y++) { raw[y * (w * 4 + 1)] = 0; Buffer.from(f.rgba.buffer, f.rgba.byteOffset + y * w * 4, w * 4).copy(raw, y * (w * 4 + 1) + 1); }
    const z = deflateSync(raw, { level: 9 });
    if (i === 0) parts.push(chunk('IDAT', z)); else { const s = Buffer.alloc(4); s.writeUInt32BE(seq++); parts.push(chunk('fdAT', Buffer.concat([s, z]))); }
  });
  parts.push(chunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(parts);
}
const pick = ['02-pseudo-c', '01-android', '05-rust', '03-graph', '09-cli-call-args', '07-tools'];
const frames = pick.map((n) => readPng(shots.find((s) => s.name === n)!.small));
writeFileSync(join(OUT, 'demo.png'), apng(frames, 2600));
console.log('animation demo.png', frames.length, 'images');

// ---------- Vidéo de présentation (enregistrée dans le navigateur) ----------
await c.send('Page.navigate', { url: 'about:blank' }); await sleep(500);
const scenes = shots.map((s) => ({ src: 'data:image/png;base64,' + s.png.toString('base64'), caption: s.caption, sub: s.sub }));
const icon = existsSync(join(ROOT, 'src', 'ui', 'web', 'icon.svg')) ? readFileSync(join(ROOT, 'src', 'ui', 'web', 'icon.svg'), 'utf8') : '';
const video = await ev(`(async () => {
  const scenes = ${JSON.stringify(scenes)}, W = 1920, H = 1080, cv = document.createElement('canvas'); cv.width = W; cv.height = H; document.body.append(cv);
  const g = cv.getContext('2d'), imgs = await Promise.all(scenes.map((s) => new Promise((r) => { const i = new Image(); i.onload = () => r(i); i.src = s.src; })));
  const logo = await new Promise((r) => { const i = new Image(); i.onload = () => r(i); i.onerror = () => r(null); i.src = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(${JSON.stringify(icon)}))); });
  const types = ['video/mp4;codecs=avc1.640028', 'video/mp4', 'video/webm;codecs=vp9', 'video/webm'], type = types.find((t) => MediaRecorder.isTypeSupported(t));
  const rec = new MediaRecorder(cv.captureStream(30), { mimeType: type, videoBitsPerSecond: 3_500_000 }), parts = [];
  rec.ondataavailable = (e) => e.data.size && parts.push(e.data);
  const bg = () => { const gr = g.createLinearGradient(0, 0, W, H); gr.addColorStop(0, '#0b1020'); gr.addColorStop(1, '#1b1446'); g.fillStyle = gr; g.fillRect(0, 0, W, H); };
  const card = (t, alpha, title, sub, extra) => { bg(); g.globalAlpha = alpha; if (logo) g.drawImage(logo, W / 2 - 80, H / 2 - 260, 160, 160); g.fillStyle = '#fff'; g.textAlign = 'center'; g.font = '700 120px "Segoe UI", system-ui, sans-serif'; g.fillText(title, W / 2, H / 2 + 20); g.font = '400 44px "Segoe UI", system-ui, sans-serif'; g.fillStyle = '#b8c7ff'; g.fillText(sub, W / 2, H / 2 + 100); if (extra) { g.font = '400 34px Consolas, monospace'; g.fillStyle = '#7ee787'; g.fillText(extra, W / 2, H / 2 + 190); } g.globalAlpha = 1; };
  const scene = (i, t, alpha) => { const im = imgs[i], z = 1 + 0.05 * t, w = 1600 * z, h = 900 * z, x = (W - w) / 2, y = (H - 120 - h) / 2 + 10; bg(); g.globalAlpha = alpha; g.shadowColor = '#0009'; g.shadowBlur = 50; g.drawImage(im, x, y, w, h); g.shadowBlur = 0; g.fillStyle = '#0b1020e6'; g.fillRect(0, H - 150, W, 150); g.textAlign = 'left'; g.fillStyle = '#fff'; g.font = '700 50px "Segoe UI", system-ui, sans-serif'; g.fillText(scenes[i].caption, 90, H - 82); g.fillStyle = '#9fb3ff'; g.font = '400 32px "Segoe UI", system-ui, sans-serif'; g.fillText(scenes[i].sub, 92, H - 34); g.globalAlpha = 1; };
  const plan = [{ d: 4000, f: (t) => card(t, Math.min(1, 0.45 + t * 2), 'Revelix', 'Reverse engineer anything — natively, with AI', '') }, ...scenes.map((_, i) => ({ d: 4600, f: (t) => scene(i, t, Math.min(1, t * 6, (1 - t) * 8)) })), { d: 5500, f: (t) => card(t, Math.min(1, t * 3), 'Revelix', 'Open source · MIT · Node.js · no Java, no Python', 'github.com/isneoz1/revelix') }];
  rec.start(500);
  for (const p of plan) { const t0 = performance.now(); for (;;) { const t = (performance.now() - t0) / p.d; if (t >= 1) break; p.f(t); await new Promise((r) => requestAnimationFrame(r)); } }
  rec.stop(); await new Promise((r) => (rec.onstop = r));
  const blob = new Blob(parts, { type }), buf = new Uint8Array(await blob.arrayBuffer());
  let s = ''; for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return { type, data: btoa(s) };
})()`, 400_000);
const ext = String(video.type).startsWith('video/mp4') ? 'mp4' : 'webm';
writeFileSync(join(OUT, `revelix-demo.${ext}`), Buffer.from(video.data, 'base64'));
console.log('vidéo', `revelix-demo.${ext}`, video.type, Math.round(Buffer.from(video.data, 'base64').length / 1024), 'Ko');

await c.send('Browser.close').catch(() => undefined);
c.close(); br.kill(); ui.kill();
process.exit(0);
