// Websites: live capture on a local server, pages that stop the reading, saved pages and captures of every kind.
import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { createServer as createSecure } from 'node:https';
import * as tls from 'node:tls';
import { gzipSync, brotliCompressSync, zstdCompressSync } from 'node:zlib';
import { call, data, put, reg, selfSigned, session, text, zip } from './helpers.ts';
import { alpn, get, hangUp } from '../src/web/net.ts';

const map = JSON.stringify({ version: 3, sources: ['webpack://shop/./src/api/client.ts', 'webpack://shop/./node_modules/react/index.js'], sourcesContent: ['export const load = (id: string) => fetch(`/api/items/${id}`);\n', null], mappings: 'AAAA' });
const app = `/*! For license information please see app.1a2b3c4d.js.LICENSE.txt */
(()=>{var e={},t={};function r(n){return e[n]}r.p="/assets/",r.u=e=>"chunk-"+({17:"cart"}[e]||e)+"."+{17:"9f8e7d6c",42:"0a1b2c3d"}[e]+".js";
const API="/api/v2";const load=id=>fetch(\`\${API}/items/\${id}\`,{method:"POST",body:JSON.stringify({name:1,price:2})});
const live=new WebSocket("wss://live.example.org/feed");navigator.serviceWorker.register("/sw.js");
r.e(17).then(()=>load(1));r.e(42);})();
//# sourceMappingURL=app.1a2b3c4d.js.map`;
const home = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>The shop &amp; more</title><meta name="generator" content="WordPress 6.4.2"><meta name="description" content="A shop made for the tests">
<link rel="stylesheet" href="/assets/site.css"><link rel="manifest" href="/site.webmanifest"><link rel="alternate" hreflang="fr" href="/fr/"><script src="/assets/app.1a2b3c4d.js" defer></script>
<script type="application/ld+json">{"@type":"Organization","name":"Shop"}</script></head><body><!-- build 4711 --><h1>Welcome to the shop</h1><p>${'Plenty of words so that the page has a text of its own. '.repeat(8)}</p>
<a href="/about">About us</a> <a href="/private/secret">Private</a> <a href="https://other.example.net/x">Elsewhere</a> <a href="mailto:hello@example.org">Write</a> <a href="tel:+33100000000">Call</a> <a href="myapp://open/1">App</a>
<form action="/login" method="post"><input name="user"><input type="password" name="pass"></form><script>window.dataLayer=[];fetch("/api/ping")</script></body></html>`;
let server: Server, base = ''; const asked: { url: string; agent: string }[] = [];
before(async () => {
  server = createServer((q, r) => {
    asked.push({ url: q.url!, agent: String(q.headers['user-agent']) });
    const send = (type: string, body: string | Buffer, h: Record<string, string | string[]> = {}, code = 200): void => { r.writeHead(code, { 'content-type': type, ...h }); r.end(body); };
    switch (q.url!.split('?')[0]) {
      case '/': r.writeHead(302, { location: '/home' }); r.end(); break;
      case '/home': send('text/html; charset=utf-8', gzipSync(home), { 'content-encoding': 'gzip', server: 'nginx/1.25.3', 'x-powered-by': 'PHP/8.2.1', 'set-cookie': ['PHPSESSID=abc; Path=/; HttpOnly; SameSite=Lax', 'lang=en; Max-Age=3600'], 'content-security-policy': "default-src 'self'; img-src * data:" }); break;
      case '/about': send('text/html', '<html><title>About</title><body><p>About the shop</p><script src="/assets/about.js"></script>'); break;
      case '/private/secret': send('text/html', '<html><title>Private</title>'); break;
      case '/assets/app.1a2b3c4d.js': send('text/javascript', brotliCompressSync(app), { 'content-encoding': 'br' }); break;
      case '/assets/app.1a2b3c4d.js.map': send('application/json', map); break;
      case '/assets/app.1a2b3c4d.js.LICENSE.txt': send('text/plain', '/** React v18.2.0 */'); break;
      case '/assets/chunk-cart.9f8e7d6c.js': send('text/javascript', 'const q="query Cart($id: ID!) { cart(id: $id) { total } }";axios.get("/api/cart");'); break;
      case '/assets/chunk-42.0a1b2c3d.js': send('text/javascript', 'WebAssembly.instantiateStreaming(fetch("engine.wasm"))'); break;
      case '/assets/engine.wasm': send('application/wasm', Buffer.from('0061736d01000000', 'hex')); break;
      case '/assets/about.js': send('text/javascript', 'fetch("/api/about")'); break;
      case '/assets/site.css': send('text/css', zstdCompressSync(Buffer.from('@import "more.css"; body{color:red}')), { 'content-encoding': 'zstd' }); break;
      case '/assets/more.css': send('text/css', 'p{margin:0}'); break;
      case '/sw.js': send('text/javascript', 'self.addEventListener("fetch",()=>{})'); break;
      case '/site.webmanifest': send('application/manifest+json', '{"name":"Shop","start_url":"/home","display":"standalone"}'); break;
      case '/robots.txt': send('text/plain', `User-agent: *\nDisallow: /private/\nSitemap: ${base}/sitemap.xml\n`); break;
      case '/sitemap.xml': send('application/xml', `<?xml version="1.0"?><urlset><url><loc>${base}/home</loc></url><url><loc>${base}/about</loc></url></urlset>`); break;
      case '/.well-known/security.txt': send('text/plain', 'Contact: mailto:security@example.org\n'); break;
      case '/challenge': send('text/html', '<html><head><title>Just a moment...</title></head><body>', { 'cf-mitigated': 'challenge', server: 'cloudflare' }, 403); break;
      case '/denied': send('text/html', '<html><title>Sign in</title>', { 'www-authenticate': 'Basic realm="staff"' }, 401); break;
      case '/spa': send('text/html', '<html><head><title>App</title></head><body><div id="root"></div><script src="/assets/about.js"></script></body></html>'); break;
      default: send('text/html', '<html><title>Not found</title>', {}, 404);
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r)); base = `http://127.0.0.1:${(server.address() as any).port}`;
  process.env.OPSIS_ALLOW_NETWORK = '1';
});
after(() => { delete process.env.OPSIS_ALLOW_NETWORK; server.closeAllConnections(); server.close(); });

test('website: a live site, from its address to its original sources', async () => {
  const o = await data('website', { url: base });
  assert.equal(o.address, `${base}/home`); assert.equal(o.title, 'The shop & more'); assert.deepEqual(o.redirects.map((s: string) => s.split(' ')[0]), ['302', '200']);
  assert.match(JSON.stringify(o.technologies), /WordPress 6\.4\.2/); assert.match(JSON.stringify(o.technologies), /Nginx 1\.25\.3/); assert.match(JSON.stringify(o.technologies), /PHP 8\.2\.1/);
  const files = (await data('website', { view: 'resources' })).map((r: any) => r.address);
  // Redirect, compressed answers, chunks named by the webpack function, module, imported style, service worker, licenses, map
  for (const f of ['/home', '/assets/app.1a2b3c4d.js', '/assets/app.1a2b3c4d.js.map', '/assets/app.1a2b3c4d.js.LICENSE.txt', '/assets/chunk-cart.9f8e7d6c.js', '/assets/chunk-42.0a1b2c3d.js', '/assets/engine.wasm', '/assets/site.css', '/assets/more.css', '/sw.js', '/site.webmanifest', '/robots.txt', '/sitemap.xml', '/.well-known/security.txt']) assert.ok(files.includes(f), `${f} missing: ${files.join(' ')}`);
  assert.ok(!files.includes('/private/secret'), 'a page that nobody asked for');
  const api = await data('website', { view: 'api' }), calls = api.in_the_code.map((q: any) => `${q.method} ${q.url}`);
  for (const q of ['POST /api/v2/items/{id}', 'GET /api/cart', 'GET /api/ping']) assert.ok(calls.includes(q), `${q} missing: ${calls.join(', ')}`);
  assert.equal(api.in_the_code.find((q: any) => q.method === 'POST').sends, 'name, price'); assert.match(api.graphql[0], /query Cart/); assert.match(api.sockets[0], /wss:\/\/live\.example\.org\/feed/);
  const src = await data('website', { view: 'sources' }); assert.equal(src.length, 2); assert.equal(src[1].bytes, 'text not in the map');
  assert.match(await text('website', { view: 'sources', path: 'src/api/client.ts' }), /export const load/);
  await assert.rejects(data('website', { view: 'sources', path: 'react/index.js' }), /does not carry its text/);
});
test('website: headers, cookies, links, conventional files', async () => {
  const h = await data('website', { url: base, view: 'headers' });
  assert.equal(h.headers.server, 'nginx/1.25.3'); assert.equal(h.security_headers['strict-transport-security'], 'absent'); assert.deepEqual(h.content_security_policy['img-src'], ['*', 'data:']);
  assert.deepEqual(h.cookies.map((k: any) => [k.name, k.http_only, k.same_site]), [['PHPSESSID', true, 'Lax'], ['lang', false, 'not set']]);
  const l = await data('website', { view: 'links' });
  assert.ok(l.inside.some((q: any) => q.address === '/about' && q.text === 'About us')); assert.match(l.outside[0], /other\.example\.net/); assert.deepEqual(l.mail_addresses, ['hello@example.org']); assert.deepEqual(l.phone_numbers, ['+33100000000']); assert.deepEqual(l.application_links, ['myapp://open/1']);
  assert.equal(l.forms[0].method, 'POST'); assert.match(l.forms[0].fields, /pass \(password\)/); assert.match(l.languages[0], /^fr /);
  const f = await data('website', { view: 'files' }), by = (n: string) => f.find((q: any) => q.file === n || q.kind === n);
  assert.deepEqual(by('robots.txt').rules[0].disallow, ['/private/']); assert.match(by('/.well-known/security.txt').text, /security@example\.org/); assert.equal(by('application manifest').name, 'Shop'); assert.deepEqual(by('comments left in the source').comments, ['build 4711']); assert.deepEqual(by('structured data (JSON-LD)').types, { Organization: 1 });
});
test('website: several pages, robots.txt respected, the same capture reused', async () => {
  const n = asked.length; await data('website', { url: base, pages: 5 }); const seen = asked.slice(n).map((q) => q.url);
  assert.ok(seen.includes('/about') && seen.includes('/assets/about.js')); assert.ok(!seen.some((u) => u.startsWith('/private')));
  const r = await call('website', { view: 'resources' }); assert.ok(r.limits!.some((s: string) => /robots\.txt asks/.test(s)), String(r.limits));
  const m = asked.length; await data('website', { url: base, view: 'links' }); assert.equal(asked.length, m, 'nothing is asked twice');
  assert.ok(asked.every((q) => /site-analysis/.test(q.agent) && !/opsis|revelix/i.test(q.agent)), 'neutral agent');
});
test('website: what stops the reading is named, never worked around', async () => {
  const a = await data('website', { url: `${base}/challenge` }); assert.equal(a.stopped_by.kind, 'bot protection'); assert.match(a.stopped_by.what, /Cloudflare/); assert.match(a.stopped_by.way_on, /HAR/);
  const b = await data('website', { url: `${base}/denied` }); assert.equal(b.stopped_by.kind, 'login'); assert.match(b.stopped_by.evidence, /staff/);
  const c = await data('website', { url: `${base}/spa` }); assert.match(c.note, /render=true/);
  await assert.rejects(data('website', { url: 'http://127.0.0.1:9/' }), /refused|127\.0\.0\.1/);
});
test('website: the certificate is checked first; a site whose certificate is refused is read all the same, and that is said', async () => {
  const { key, cert } = selfSigned(); let n = 0;
  const srv = createSecure({ key, cert, ALPNProtocols: ['http/1.1'] }, (_q, r) => { n++; r.writeHead(200, { 'content-type': 'text/html' }); r.end('<title>Signed by itself</title><p>x</p>'); });
  await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok)); const port = (srv.address() as { port: number }).port, url = `https://127.0.0.1:${port}/`;
  try {
    const l = await Promise.all(Array.from({ length: 8 }, () => get(url)));
    assert.equal(n, 8, 'nothing is asked on a refused connection');
    for (const r of l) assert.deepEqual([r.status, r.tls?.valid, r.tls?.problem], [200, false, 'DEPTH_ZERO_SELF_SIGNED_CERT']);
    assert.equal(await alpn('127.0.0.1', port), 'http/1.1');
    const s = await data('website', { url }); assert.match(JSON.stringify(s), /DEPTH_ZERO_SELF_SIGNED_CERT/);
    // The same certificate, once this computer trusts it (Node.js 22.19 or 24.5 and later)
    hangUp(); const { setDefaultCACertificates: trust, getCACertificates: trusted } = tls as any;
    if (trust && trusted) { const own = trusted('default'); trust([...own, cert]); try { assert.deepEqual([(await get(url)).tls?.valid, await alpn('127.0.0.1', port)], [true, 'http/1.1']); } finally { trust(own); } }
  } finally { hangUp(); srv.close(); srv.closeAllConnections(); }
});
test('website: limits are said', async () => {
  const r = await call('website', { url: base, files: 14, refresh: true }); assert.ok(r.limits!.some((s: string) => /limit of 14 reached/.test(s)), String(r.limits));
});
test('website: a file of the site opens as a target, the site is saved and read again', async () => {
  const s = await data('website', { url: base, refresh: true }), o = await data('website', { target: s.target, view: 'open', path: 'app.1a2b3c4d.js' }); assert.equal(o.type, 'JavaScript'); assert.equal((await data('js', {})).lines > 0, true);
  const w = await data('website', { target: s.target, view: 'open', path: 'engine.wasm' }); assert.match(w.type, /WebAssembly/);
  process.env.OPSIS_ALLOW_WRITE = '1';
  try {
    const har = put('x.har', '') + '.copy.har', d = await data('website', { target: s.target, view: 'save', out: har }); assert.ok(d.answers > 10);
    const again = await data('website', { target: har }); assert.equal(again.title, 'The shop & more'); assert.equal((await data('website', { target: har, view: 'sources' })).length, 2);
    const dir = har + '.dir', e = await data('website', { target: s.target, view: 'save', out: dir }); assert.ok(e.files > 10); assert.match(e.original_sources, /^1 in/);
    const f = await data('website', { dir }); assert.match(JSON.stringify(f.technologies), /WordPress/);
  } finally { delete process.env.OPSIS_ALLOW_WRITE; }
});
test('website: HAR of a browser, with the calls really made', async () => {
  const e = (method: string, url: string, mimeType: string, body: string, status = 200, sent?: string): any => ({ startedDateTime: '2026-12-01T10:00:00Z', time: 5, request: { method, url, headers: [{ name: 'Accept', value: '*/*' }], ...(sent ? { postData: { mimeType: 'application/json', text: sent } } : {}) }, response: { status, headers: [{ name: 'Content-Type', value: mimeType }], content: { size: body.length, mimeType, text: body } } });
  const p = put('visit.har', JSON.stringify({ log: { version: '1.2', creator: { name: 'WebInspector' }, entries: [e('GET', 'https://shop.example.org/', 'text/html', home), e('GET', 'https://api.example.org/v1/items/1234?lang=en', 'application/json', '{}'), e('GET', 'https://api.example.org/v1/items/5678?lang=fr', 'application/json', '{"token":"one-of-a-kind-value"}'), e('POST', 'https://api.example.org/v1/cart', 'application/json', '{}', 201, '{"id":1}')] } }));
  const r = await data('website', { target: p, view: 'api' }), g = r.observed.find((q: any) => q.url.endsWith('/v1/items/{id}')); assert.equal(g.calls, 2); assert.equal(g.parameters, 'lang'); assert.equal(r.observed.find((q: any) => q.method === 'POST').sent, '{"id":1}');
  // The capture is a container: what the answers hold is searched, with its place
  const u = await data('unpack', { target: p }); assert.ok(JSON.stringify(u).includes('api.example.org/v1/items/5678@lang=fr'));
  const s = await data('search_bytes', { target: p, text: 'one-of-a-kind-value' }); assert.match(JSON.stringify(s), /items\/5678/);
});
test('website: MHTML, WARC, Safari web archive, Burp, folder in a ZIP', async () => {
  const mh = `From: <Saved by Blink>\r\nSnapshot-Content-Location: https://blog.example.org/post\r\nSubject: Post\r\nDate: Mon, 1 Dec 2026 10:00:00 -0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related;\r\n\ttype="text/html";\r\n\tboundary="----B"\r\n\r\n\r\n------B\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-Location: https://blog.example.org/post\r\n\r\n<html><title>Caf=C3=A9</title><link rel=3D"stylesheet" href=3D"/s.css">\r\n------B\r\nContent-Type: text/css\r\nContent-Transfer-Encoding: base64\r\nContent-Location: https://blog.example.org/s.css\r\n\r\n${Buffer.from('p{color:blue}').toString('base64')}\r\n------B--\r\n`;
  const a = await data('website', { target: put('post.mhtml', mh) }); assert.equal(a.address, 'https://blog.example.org/post'); assert.match((await data('website', { view: 'resources', filter: 'css' }))[0].address, /\/s\.css/);
  const http = (type: string, body: Buffer, h = ''): Buffer => Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Type: ${type}\r\n${h}\r\n`), body]), rec = (uri: string, type: string, b: Buffer): Buffer => Buffer.concat([Buffer.from(`WARC/1.0\r\nWARC-Type: ${type}\r\nWARC-Target-URI: ${uri}\r\nWARC-Date: 2026-12-01T00:00:00Z\r\nContent-Length: ${b.length}\r\n\r\n`), b, Buffer.from('\r\n\r\n')]);
  const gz = gzipSync(home), chunked = Buffer.concat([Buffer.from(`${gz.length.toString(16)}\r\n`), gz, Buffer.from('\r\n0\r\n\r\n')]), warc = Buffer.concat([rec('https://shop.example.org/', 'response', http('text/html', chunked, 'Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n')), rec('https://shop.example.org/a.js', 'response', http('text/javascript', Buffer.from('fetch("/api/old")')))]);
  const w = await data('website', { target: put('c.warc', warc) }); assert.equal(w.title, 'The shop & more'); assert.equal((await data('website', { target: put('c2.warc.gz', gzipSync(warc)) })).title, 'The shop & more');
  const burp = `<?xml version="1.0"?>\n<items burpVersion="2026.1" exportTime="x"><item><time>t</time><url><![CDATA[https://shop.example.org/]]></url><host ip="203.0.113.5">shop.example.org</host><method><![CDATA[GET]]></method><request base64="true"><![CDATA[${Buffer.from('GET / HTTP/1.1\r\nHost: shop.example.org\r\n\r\n').toString('base64')}]]></request><status>200</status><response base64="true"><![CDATA[${http('text/html', Buffer.from(home)).toString('base64')}]]></response></item></items>`;
  const b = await data('website', { target: put('b.xml', burp) }); assert.equal(b.title, 'The shop & more'); assert.equal(b.server.address, '203.0.113.5');
  const plist = `<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>WebMainResource</key><dict><key>WebResourceURL</key><string>https://shop.example.org/</string><key>WebResourceMIMEType</key><string>text/html</string><key>WebResourceTextEncodingName</key><string>UTF-8</string><key>WebResourceData</key><data>${Buffer.from(home).toString('base64')}</data></dict></dict></plist>`;
  assert.equal((await data('website', { target: put('s.webarchive', plist) })).title, 'The shop & more');
  const z = await data('website', { target: put('site.zip', zip({ 'dist/index.html': home, 'dist/assets/app.1a2b3c4d.js': app, 'dist/assets/app.1a2b3c4d.js.map': map })) }); assert.equal(z.title, 'The shop & more'); assert.match(z.original_sources, /^2 files named by 1 source map, 1 with their text/);
  await assert.rejects(data('website', { target: put('n.bin', Buffer.alloc(64, 7)) }), /is not web content/);
});
void reg; void session;
