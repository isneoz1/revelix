// Captures réseau : pcap, pcapng ; dissection Ethernet/IP/TCP/UDP/DNS/TLS/HTTP, réassemblage des flux.
export interface Pkt { n: number; ts: number; len: number; data: Buffer; link: number; src?: string; dst?: string; proto?: string; sport?: number; dport?: number; payload?: Buffer; seq?: number; ack?: number; flags?: string; info?: string }
export function readPcap(b: Buffer, max = 2_000_000): { packets: Pkt[]; link: number; format: string; notes: string[] } {
  const out: Pkt[] = [], notes: string[] = [];
  const m = b.readUInt32LE(0);
  if (m === 0x0a0d0d0a) {
    let le = true, links: { link: number; res: number }[] = [];
    for (let p = 0; p + 12 <= b.length && out.length < max;) {
      const t = le ? b.readUInt32LE(p) : b.readUInt32BE(p);
      if (t === 0x0a0d0d0a) { le = b.readUInt32LE(p + 8) === 0x1a2b3c4d; links = []; }
      const u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), u16 = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)), len = u32(p + 4);
      if (len < 12 || p + len > b.length) { notes.push('fichier tronqué'); break; }
      if (t === 1) { let res = 1e-6; for (let q = p + 16; q + 4 <= p + len - 4;) { const id = u16(q), l = u16(q + 2); if (id === 0) break; if (id === 9) { const r = b[q + 4]; res = r & 0x80 ? 2 ** -(r & 0x7f) : 10 ** -r; } q += 4 + Math.ceil(l / 4) * 4; } links.push({ link: u16(p + 8), res }); }
      else if (t === 6) { const i = links[u32(p + 8)] ?? { link: 1, res: 1e-6 }, ts = (u32(p + 12) * 4294967296 + u32(p + 16)) * i.res, cl = u32(p + 20); out.push({ n: out.length + 1, ts, len: u32(p + 24), data: b.subarray(p + 28, p + 28 + cl), link: i.link }); }
      else if (t === 3) out.push({ n: out.length + 1, ts: 0, len: u32(p + 8), data: b.subarray(p + 12, p + len - 4), link: links[0]?.link ?? 1 });
      else if (t === 10) notes.push('secrets TLS inclus dans la capture (bloc DSB)');
      p += len;
    }
    for (const p of out) dissect(p);
    return { packets: out, link: links[0]?.link ?? 1, format: 'pcapng', notes };
  }
  const le = m === 0xa1b2c3d4 || m === 0xa1b23c4d, ns = m === 0xa1b23c4d || m === 0x4d3cb2a1;
  if (!le && m !== 0xd4c3b2a1 && m !== 0x4d3cb2a1) throw new Error('Capture pcap attendue');
  const u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), link = u32(20) & 0xfffffff;
  for (let p = 24; p + 16 <= b.length && out.length < max;) { const cl = u32(p + 8); if (cl > 1 << 26 || p + 16 + cl > b.length) { notes.push('dernier paquet tronqué'); break; } out.push({ n: out.length + 1, ts: u32(p) + u32(p + 4) * (ns ? 1e-9 : 1e-6), len: u32(p + 12), data: b.subarray(p + 16, p + 16 + cl), link }); p += 16 + cl; }
  for (const p of out) dissect(p);
  return { packets: out, link, format: 'pcap', notes };
}
const ip4 = (b: Buffer, o: number) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
const ip6 = (b: Buffer, o: number) => { const g = Array.from({ length: 8 }, (_, i) => b.readUInt16BE(o + i * 2).toString(16)); let bs = -1, bl = 0; for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && g[j] === '0') j++; if (j - i > bl) { bl = j - i; bs = i; } } return bl > 1 ? `${g.slice(0, bs).join(':')}::${g.slice(bs + bl).join(':')}` : g.join(':'); };
function dissect(p: Pkt) {
  const b = p.data;
  try {
    let o = 0, et = 0;
    switch (p.link) { case 1: et = b.readUInt16BE(12); o = 14; while (et === 0x8100 || et === 0x88a8) { et = b.readUInt16BE(o + 2); o += 4; } break; case 0: case 108: et = [2].includes(b.readUInt32LE(0)) || b.readUInt32BE(0) === 2 ? 0x800 : 0x86dd; o = 4; break; case 101: case 12: case 14: case 228: case 229: et = b[0] >> 4 === 6 ? 0x86dd : 0x800; break; case 113: et = b.readUInt16BE(14); o = 16; break; case 276: et = b.readUInt16BE(0); o = 20; break; default: p.proto = `lien ${p.link}`; if (p.link === 189 || p.link === 220 || p.link === 249) p.proto = 'USB'; return; }
    if (et === 0x806) { p.proto = 'ARP'; p.src = ip4(b, o + 14); p.dst = ip4(b, o + 24); p.info = b.readUInt16BE(o + 6) === 1 ? `qui a ${p.dst} ?` : `${p.src} est à ${b.toString('hex', o + 8, o + 14)}`; return; }
    let pr: number, l4: number, end = b.length;
    if (et === 0x800) { const ihl = (b[o] & 15) * 4; p.src = ip4(b, o + 12); p.dst = ip4(b, o + 16); pr = b[o + 9]; end = Math.min(b.length, o + (b.readUInt16BE(o + 2) || b.length)); l4 = o + ihl; if (b.readUInt16BE(o + 6) & 0x1fff) { p.proto = 'IPv4 (fragment)'; return; } }
    else if (et === 0x86dd) { p.src = ip6(b, o + 8); p.dst = ip6(b, o + 24); pr = b[o + 6]; end = Math.min(b.length, o + 40 + b.readUInt16BE(o + 4)); l4 = o + 40; while ([0, 43, 60].includes(pr)) { const n = b[l4]; l4 += (b[l4 + 1] + 1) * 8; pr = n; } }
    else { p.proto = `0x${et.toString(16)}`; return; }
    if (pr === 6) { p.proto = 'TCP'; p.sport = b.readUInt16BE(l4); p.dport = b.readUInt16BE(l4 + 2); p.seq = b.readUInt32BE(l4 + 4); p.ack = b.readUInt32BE(l4 + 8); const f = b[l4 + 13]; p.flags = [[2, 'SYN'], [16, 'ACK'], [1, 'FIN'], [4, 'RST'], [8, 'PSH'], [32, 'URG']].filter(([x]) => f & (x as number)).map(([, n]) => n).join(','); p.payload = b.subarray(l4 + (b[l4 + 12] >> 4) * 4, end); app(p); }
    else if (pr === 17) { p.proto = 'UDP'; p.sport = b.readUInt16BE(l4); p.dport = b.readUInt16BE(l4 + 2); p.payload = b.subarray(l4 + 8, Math.min(end, l4 + b.readUInt16BE(l4 + 4) || end)); app(p); }
    else if (pr === 1 || pr === 58) { p.proto = pr === 1 ? 'ICMP' : 'ICMPv6'; p.info = `type ${b[l4]} code ${b[l4 + 1]}`; }
    else p.proto = ({ 2: 'IGMP', 47: 'GRE', 50: 'ESP', 51: 'AH', 89: 'OSPF', 132: 'SCTP' } as any)[pr] ?? `IP ${pr}`;
  } catch { p.proto ??= 'tronqué'; }
}
function app(p: Pkt) {
  const d = p.payload!, ports = [p.sport, p.dport];
  if (!d.length) return;
  if (p.proto === 'UDP' && (ports.includes(53) || ports.includes(5353))) { try { const r = dns(d); p.proto = ports.includes(53) ? 'DNS' : 'mDNS'; p.info = r; } catch { /* pas du DNS */ } return; }
  if (p.proto === 'UDP' && (ports.includes(67) || ports.includes(68))) { p.proto = 'DHCP'; return; }
  if (p.proto === 'UDP' && ports.includes(123)) { p.proto = 'NTP'; return; }
  if (p.proto === 'UDP' && d.length > 20 && (d[0] & 0xc0) === 0xc0 && d.readUInt32BE(1) !== 0) { p.proto = 'QUIC'; p.info = `version 0x${d.readUInt32BE(1).toString(16)}`; return; }
  if (p.proto === 'TCP') {
    if (d[0] === 0x16 && d[1] === 3 && d.length > 5) { p.proto = 'TLS'; p.info = tlsHello(d); return; }
    if ((d[0] === 0x17 || d[0] === 0x14 || d[0] === 0x15) && d[1] === 3) { p.proto = 'TLS'; p.info = { 0x17: 'données', 0x14: 'ChangeCipherSpec', 0x15: 'alerte' }[d[0] as 0x17]; return; }
    const s = d.toString('latin1', 0, Math.min(d.length, 300));
    const h = s.match(/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) (\S+) HTTP\/[\d.]+/) ?? s.match(/^HTTP\/[\d.]+ (\d+) ?([^\r\n]*)/);
    if (h) { p.proto = 'HTTP'; p.info = h[0]; return; }
    if (/^SSH-/.test(s)) { p.proto = 'SSH'; p.info = s.split(/\r?\n/)[0]; return; }
    if (/^(220 |EHLO|HELO|MAIL FROM)/i.test(s) && ports.some((x) => [25, 587, 465].includes(x!))) { p.proto = 'SMTP'; p.info = s.split(/\r?\n/)[0]; }
    if (ports.includes(21) && /^\d{3} |^(USER|PASS|RETR|LIST)/.test(s)) { p.proto = 'FTP'; p.info = /^PASS/.test(s) ? 'PASS ***' : s.split(/\r?\n/)[0]; }
    if (d.length > 8 && d.readUInt32BE(4) === 0xff534d42 || (d.length > 8 && d.readUInt32BE(4) === 0xfe534d42)) p.proto = 'SMB';
    if (d[0] === 0x10 && d.includes('MQTT')) p.proto = 'MQTT';
  }
}
export function dns(d: Buffer): string {
  const name = (o: number, depth = 0): [string, number] => { let s = '', p = o, jump = -1; for (let g = 0; g < 128; g++) { const l = d[p]; if (l === undefined) throw new Error('dns'); if (l === 0) { p++; break; } if ((l & 0xc0) === 0xc0) { if (jump < 0) jump = p + 2; p = ((l & 0x3f) << 8) | d[p + 1]; if (++depth > 20) break; continue; } s += (s ? '.' : '') + d.toString('latin1', p + 1, p + 1 + l); p += 1 + l; } return [s, jump < 0 ? p : jump]; };
  const T: Record<number, string> = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 43: 'DS', 46: 'RRSIG', 48: 'DNSKEY', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY' };
  const fl = d.readUInt16BE(2), qd = d.readUInt16BE(4), an = d.readUInt16BE(6), out: string[] = [];
  if (qd > 20 || an > 200) throw new Error('dns');
  let p = 12;
  for (let i = 0; i < qd; i++) { const [n, q] = name(p); out.push(`${fl & 0x8000 ? 'réponse' : 'question'} ${n} ${T[d.readUInt16BE(q)] ?? d.readUInt16BE(q)}`); p = q + 4; }
  if (fl & 15) out.push(['', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'][fl & 15] ?? `code ${fl & 15}`);
  for (let i = 0; i < an; i++) { const [, q] = name(p), t = d.readUInt16BE(q), l = d.readUInt16BE(q + 8), v = q + 10; out.push(t === 1 ? ip4(d, v) : t === 28 ? ip6(d, v) : t === 5 || t === 2 || t === 12 ? name(v)[0] : t === 16 ? JSON.stringify(d.toString('latin1', v + 1, v + l)) : T[t] ?? `type ${t}`); p = v + l; }
  return out.join(' → ');
}
export function tlsHello(d: Buffer): string {
  try {
    if (d[5] === 2) { const v = d.readUInt16BE(9), sl = d[43], cs = d.readUInt16BE(44 + sl); return `ServerHello version 0x${v.toString(16)} suite 0x${cs.toString(16).padStart(4, '0')}`; }
    if (d[5] === 11) return 'Certificate';
    if (d[5] !== 1) return `poignée de main ${d[5]}`;
    let p = 43;
    p += 1 + d[p];
    const nc = d.readUInt16BE(p) / 2; p += 2;
    const suites: number[] = []; for (let i = 0; i < nc; i++, p += 2) suites.push(d.readUInt16BE(p));
    p += 1 + d[p];
    const end = Math.min(d.length, p + 2 + d.readUInt16BE(p)); p += 2;
    let sni = '', alpn = '', vers: string[] = [];
    const exts: number[] = [];
    while (p + 4 <= end) { const t = d.readUInt16BE(p), l = d.readUInt16BE(p + 2), v = p + 4; exts.push(t); if (t === 0) sni = d.toString('latin1', v + 5, v + 5 + d.readUInt16BE(v + 3)); if (t === 16) { const a: string[] = []; for (let q = v + 2; q < v + l; q += 1 + d[q]) a.push(d.toString('latin1', q + 1, q + 1 + d[q])); alpn = a.join(','); } if (t === 43) for (let q = v + 1; q + 1 < v + l; q += 2) { const x = d.readUInt16BE(q); if ((x & 0x0f0f) !== 0x0a0a) vers.push(({ 0x304: '1.3', 0x303: '1.2', 0x302: '1.1', 0x301: '1.0' } as any)[x] ?? x.toString(16)); } p = v + l; }
    return `ClientHello${sni ? ` SNI=${sni}` : ''}${alpn ? ` ALPN=${alpn}` : ''}${vers.length ? ` TLS ${vers.join('/')}` : ''} ${nc} suites, ${exts.length} extensions`;
  } catch { return 'poignée de main'; }
}
export interface Flow { key: string; proto: string; a: string; b: string; packets: number; bytesA: number; bytesB: number; start: number; end: number; info: string[]; app: string }
export function flows(ps: Pkt[]): Flow[] {
  const m = new Map<string, Flow>();
  for (const p of ps) {
    if (!p.src || !p.dst) continue;
    const l4 = p.sport !== undefined, A = l4 ? `${p.src}:${p.sport}` : p.src, B = l4 ? `${p.dst}:${p.dport}` : p.dst, base = p.flags !== undefined ? 'TCP' : l4 ? 'UDP' : p.proto!, k1 = `${base} ${A} ${B}`, k2 = `${base} ${B} ${A}`;
    let f = m.get(k1), fw = true;
    if (!f) { f = m.get(k2); fw = !f; }
    if (!f) { f = { key: k1, proto: base, a: A, b: B, packets: 0, bytesA: 0, bytesB: 0, start: p.ts, end: p.ts, info: [], app: '' }; m.set(k1, f); }
    f.packets++; f.end = p.ts;
    const n = p.payload?.length ?? 0;
    if (m.get(k1) === f && fw) f.bytesA += n; else f.bytesB += n;
    if (p.proto !== base && p.proto) f.app = p.proto;
    if (p.info && f.info.length < 6 && !f.info.includes(p.info)) f.info.push(p.info);
  }
  return [...m.values()];
}
/** Réassemble un flux TCP (ou concatène un flux UDP) : deux sens. */
export function stream(ps: Pkt[], key: string): { a: Buffer; b: Buffer } {
  const [, A, B] = key.split(' ');
  const side = (from: string, to: string): Buffer => {
    const l = ps.filter((p) => `${p.src}:${p.sport}` === from && `${p.dst}:${p.dport}` === to && p.payload?.length);
    if (!l.length) return Buffer.alloc(0);
    if (l[0].seq === undefined) return Buffer.concat(l.map((p) => p.payload!));
    const base = l.reduce((m, p) => (((p.seq! - m) | 0) < 0 ? p.seq! : m), l[0].seq!), seg = l.map((p) => ({ o: (p.seq! - base) >>> 0, d: p.payload! })).sort((x, y) => x.o - y.o);
    const out: Buffer[] = [];
    let at = 0;
    for (const s of seg) { if (s.o + s.d.length <= at) continue; if (s.o > at) { const gap = Math.min(s.o - at, 1 << 20); out.push(Buffer.from(`\n[${s.o - at} octets manquants]\n`)); void gap; at = s.o; } out.push(s.d.subarray(at - s.o)); at = s.o + s.d.length; if (at > 1 << 28) break; }
    return Buffer.concat(out);
  };
  return { a: side(A, B), b: side(B, A) };
}
/** Échanges HTTP/1 d'un flux. */
export function http(s: Buffer): { head: string; body: Buffer }[] { const out: { head: string; body: Buffer }[] = []; let p = 0; while (p < s.length && out.length < 1000) { const e = s.indexOf('\r\n\r\n', p, 'latin1'); if (e < 0) break; const head = s.toString('latin1', p, e); if (!/^(HTTP\/|[A-Z]+ \S+ HTTP\/)/.test(head)) break; let q = e + 4; const cl = Number(head.match(/^content-length:\s*(\d+)/im)?.[1] ?? NaN); let body: Buffer; if (/^transfer-encoding:.*chunked/im.test(head)) { const parts: Buffer[] = []; for (;;) { const nl = s.indexOf('\r\n', q, 'latin1'); if (nl < 0) { q = s.length; break; } const n = parseInt(s.toString('latin1', q, nl), 16); if (!n) { q = nl + 4; break; } parts.push(s.subarray(nl + 2, nl + 2 + n)); q = nl + 4 + n; } body = Buffer.concat(parts); } else if (Number.isFinite(cl)) { body = s.subarray(q, q + cl); q += cl; } else if (/^HTTP\//.test(head) && !/^HTTP\/[\d.]+ (1\d\d|204|304)/.test(head)) { body = s.subarray(q); q = s.length; } else body = Buffer.alloc(0); out.push({ head, body }); p = q; } return out; }
