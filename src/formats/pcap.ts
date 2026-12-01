// Captures réseau : pcap, pcapng ; dissection Ethernet/IP/TCP/UDP/DNS/TLS/HTTP, réassemblage des flux, empreintes TLS.
import { createCipheriv, createDecipheriv, createHash, createHmac } from 'node:crypto';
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
    if (out.length >= max) notes.push(`${max} paquets lus au plus : la suite de la capture n’est pas lue`);
    for (const p of out) dissect(p);
    return { packets: out, link: links[0]?.link ?? 1, format: 'pcapng', notes };
  }
  const le = m === 0xa1b2c3d4 || m === 0xa1b23c4d, ns = m === 0xa1b23c4d || m === 0x4d3cb2a1;
  if (!le && m !== 0xd4c3b2a1 && m !== 0x4d3cb2a1) throw new Error('Capture pcap attendue');
  const u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), link = u32(20) & 0xfffffff;
  for (let p = 24; p + 16 <= b.length && out.length < max;) { const cl = u32(p + 8); if (cl > 1 << 26 || p + 16 + cl > b.length) { notes.push('dernier paquet tronqué'); break; } out.push({ n: out.length + 1, ts: u32(p) + u32(p + 4) * (ns ? 1e-9 : 1e-6), len: u32(p + 12), data: b.subarray(p + 16, p + 16 + cl), link }); p += 16 + cl; }
  if (out.length >= max) notes.push(`${max} paquets lus au plus : la suite de la capture n’est pas lue`);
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
// ───── Empreintes TLS : JA3 et JA3S (Salesforce, licence BSD-3), JA4 (FoxIO, licence BSD-3) ─────
/** Valeurs GREASE (RFC 8701 : 0x0a0a, 0x1a1a… 0xfafa), ignorées par toutes les empreintes. */
export const isGrease = (v: number) => (v & 0x0f0f) === 0x0a0a && v >> 8 === (v & 0xff);
export interface Hello { client: boolean; legacy: number; versions: number[]; ciphers: number[]; exts: number[]; groups: number[]; formats: number[]; sigs: number[]; sni: string; alpn: Buffer[] }
/** Message ClientHello (1) ou ServerHello (2) complet : type, longueur sur 3 octets, corps. */
export function parseHello(m: Buffer): Hello | null {
  try {
    const t = m[0];
    if (t !== 1 && t !== 2) return null;
    const end = Math.min(m.length, 4 + m.readUIntBE(1, 3));
    let p = 4;
    const h: Hello = { client: t === 1, legacy: m.readUInt16BE(p), versions: [], ciphers: [], exts: [], groups: [], formats: [], sigs: [], sni: '', alpn: [] };
    p += 34;
    p += 1 + m[p];
    if (t === 1) { const n = m.readUInt16BE(p); p += 2; for (let i = 0; i + 1 < n && p + i + 2 <= end; i += 2) h.ciphers.push(m.readUInt16BE(p + i)); p += n; p += 1 + m[p]; }
    else { h.ciphers.push(m.readUInt16BE(p)); p += 3; }
    if (p + 2 <= end) {
      const e = Math.min(end, p + 2 + m.readUInt16BE(p));
      p += 2;
      while (p + 4 <= e) {
        const ty = m.readUInt16BE(p), l = m.readUInt16BE(p + 2), v = p + 4, ve = Math.min(e, v + l);
        h.exts.push(ty);
        const u16s = (from: number, to: number, into: number[]) => { for (let q = from; q + 2 <= Math.min(ve, to); q += 2) into.push(m.readUInt16BE(q)); };
        if (ty === 0 && t === 1 && v + 5 <= ve) h.sni = m.toString('latin1', v + 5, Math.min(ve, v + 5 + m.readUInt16BE(v + 3)));
        else if (ty === 10 && v + 2 <= ve) u16s(v + 2, v + 2 + m.readUInt16BE(v), h.groups);
        else if (ty === 11 && v + 1 <= ve) for (let q = v + 1; q < Math.min(ve, v + 1 + m[v]); q++) h.formats.push(m[q]);
        else if (ty === 13 && v + 2 <= ve) u16s(v + 2, v + 2 + m.readUInt16BE(v), h.sigs);
        else if (ty === 16 && v + 2 <= ve) for (let q = v + 2; q < ve; q += 1 + m[q]) h.alpn.push(m.subarray(q + 1, Math.min(ve, q + 1 + m[q])));
        else if (ty === 43) { if (t === 1) { if (v + 1 <= ve) u16s(v + 1, v + 1 + m[v], h.versions); } else if (v + 2 <= ve) h.versions.push(m.readUInt16BE(v)); }
        p = v + l;
      }
    }
    return h;
  } catch { return null; }
}
const md5 = (s: string) => createHash('md5').update(s).digest('hex'), sha12 = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 12);
const noGrease = (l: number[]) => l.filter((v) => !isGrease(v));
/** JA3 (client : version, suites, extensions, groupes, formats de points) ou JA3S (serveur : version, suite, extensions). */
export function ja3(h: Hello): { text: string; hash: string } {
  const text = h.client ? [h.legacy, noGrease(h.ciphers).join('-'), noGrease(h.exts).join('-'), noGrease(h.groups).join('-'), h.formats.join('-')].join(',') : [h.legacy, h.ciphers[0] ?? '', noGrease(h.exts).join('-')].join(',');
  return { text, hash: md5(text) };
}
const TLSV: Record<number, string> = { 0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3', 0x0002: 's2', 0xfeff: 'd1', 0xfefd: 'd2', 0xfefc: 'd3' };
/** JA4 d'un ClientHello : protocole (t TCP, q QUIC, d DTLS), version la plus haute proposée, SNI présent (d) ou non (i),
 *  nombres de suites et d'extensions, premier et dernier caractères du premier ALPN ; puis empreinte des suites triées,
 *  et des extensions triées (sans SNI ni ALPN) suivies des algorithmes de signature dans leur ordre. raw : la forme lisible. */
export function ja4(h: Hello, proto: 't' | 'q' | 'd' = 't'): { ja4: string; raw: string } {
  const x4 = (v: number) => v.toString(16).padStart(4, '0'), n2 = (n: number) => String(Math.min(n, 99)).padStart(2, '0');
  const vs = noGrease(h.versions), ver = TLSV[vs.length ? Math.max(...vs) : h.legacy] ?? '00', cs = noGrease(h.ciphers), es = noGrease(h.exts);
  const f = h.alpn[0], an = (c: number) => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
  const alpn = !f?.length ? '00' : an(f[0]) && an(f[f.length - 1]) ? String.fromCharCode(f[0], f[f.length - 1]) : ((hx: string) => hx[0] + hx[hx.length - 1])(f.toString('hex'));
  const a = `${proto}${ver}${es.includes(0) ? 'd' : 'i'}${n2(cs.length)}${n2(es.length)}${alpn}`;
  const bl = cs.map(x4).sort().join(','), el = es.filter((e) => e !== 0 && e !== 0x10).map(x4).sort().join(','), sg = noGrease(h.sigs).map(x4).join(','), cl = sg ? `${el}_${sg}` : el;
  return { ja4: `${a}_${bl ? sha12(bl) : '000000000000'}_${el ? sha12(cl) : '000000000000'}`, raw: `${a}_${bl}_${cl}` };
}
/** Messages de poignée de main TLS au début d'un flux : enregistrements 0x16 réunis (un message peut en couvrir
 *  plusieurs), jusqu'au premier enregistrement chiffré. */
export function handshakeMessages(s: Buffer, max = 8): Buffer[] {
  const hs: Buffer[] = [];
  for (let p = 0; p + 5 <= s.length;) {
    const type = s[p], len = s.readUInt16BE(p + 3);
    if (s[p + 1] !== 3 || len > 18432) break;
    if (type === 0x16) hs.push(s.subarray(p + 5, Math.min(s.length, p + 5 + len)));
    else if (type !== 0x14) break;
    p += 5 + len;
  }
  const all = Buffer.concat(hs), out: Buffer[] = [];
  for (let q = 0; q + 4 <= all.length && out.length < max;) { const n = all.readUIntBE(q + 1, 3); if (q + 4 + n > all.length) break; out.push(all.subarray(q, q + 4 + n)); q += 4 + n; }
  return out;
}
/** Début de chaque sens de chaque connexion TCP (64 Kio au plus), réassemblé par numéro de séquence : une poignée de
 *  main découpée en plusieurs segments (ClientHello post-quantique de 1,8 Kio et plus) se lit entière. */
function tcpHeads(ps: Pkt[], max = 65536): Map<string, Buffer> {
  const segs = new Map<string, { seq: number; d: Buffer }[]>(), size = new Map<string, number>();
  for (const p of ps) {
    if (p.seq === undefined || !p.payload?.length || p.sport === undefined) continue;
    const k = `${p.src}:${p.sport}>${p.dst}:${p.dport}`, n = size.get(k) ?? 0;
    if (n >= max) continue;
    let l = segs.get(k);
    if (!l) segs.set(k, (l = []));
    l.push({ seq: p.seq, d: p.payload });
    size.set(k, n + p.payload.length);
  }
  const out = new Map<string, Buffer>();
  for (const [k, l] of segs) {
    const base = l.reduce((m, s) => (((s.seq - m) | 0) < 0 ? s.seq : m), l[0].seq), parts: Buffer[] = [];
    let at = 0;
    for (const s of l.map((q) => ({ o: (q.seq - base) >>> 0, d: q.d })).sort((x, y) => x.o - y.o)) { if (s.o > at) break; if (s.o + s.d.length <= at) continue; parts.push(s.d.subarray(at - s.o)); at = s.o + s.d.length; }
    out.set(k, Buffer.concat(parts));
  }
  return out;
}
export interface TlsSession { client: string; server: string; hello?: Hello; serverHello?: Hello; quic?: string; incomplete?: boolean; starttls?: boolean }
/** Début de la poignée de main TLS d'un flux : tout de suite, ou après un échange en clair qui la négocie (STARTTLS
 *  de SMTP, IMAP, POP3, FTP AUTH TLS, XMPP : texte ; SSLRequest de PostgreSQL : 8 octets). -1 sinon. */
function tlsStart(s: Buffer, type: 1 | 2): number {
  if (s[0] === 0x16 && s[1] === 3) return s[5] === type ? 0 : -1;
  const pg = s.length > 8 && s.readUInt32BE(0) === 8 && s.readUInt32BE(4) === 80877103 ? 8 : -1;
  for (let i = s.indexOf(0x16); i >= 0 && i + 6 <= s.length && i < 16384; i = s.indexOf(0x16, i + 1)) {
    if (s[i + 1] !== 3 || s[i + 2] > 4 || s[i + 5] !== type) continue;
    if (i === pg) return i;
    // Ce qui précède doit être un dialogue texte (lignes imprimables), comme dans les protocoles à STARTTLS
    let text = true;
    for (let k = 0; k < i && text; k++) { const ch = s[k]; text = ch === 9 || ch === 10 || ch === 13 || (ch >= 0x20 && ch < 0x7f); }
    if (text || (type === 2 && s[0] === 0x53 /* « S » : PostgreSQL accepte */ && i === 1)) return i;
  }
  return -1;
}
/** Connexions TLS d'une capture (sur tout port, STARTTLS compris) : ClientHello et ServerHello réassemblés. Une
 *  connexion dont le ClientHello n'est pas entier dans la capture (segments manquants) est rendue « incomplete ». */
export function tlsSessions(ps: Pkt[]): TlsSession[] {
  const heads = tcpHeads(ps), out: TlsSession[] = [];
  for (const [k, s] of heads) {
    const at = tlsStart(s, 1);
    if (at < 0) continue;
    const [A, B] = k.split('>'), m = handshakeMessages(s.subarray(at), 2).find((q) => q[0] === 1), starttls = at > 0 ? { starttls: true } : {};
    if (!m) { out.push({ client: A, server: B, incomplete: true, ...starttls }); continue; }
    const back = heads.get(`${B}>${A}`), bt = back ? tlsStart(back, 2) : -1, sm = back && bt >= 0 ? handshakeMessages(back.subarray(bt), 4).find((q) => q[0] === 2) : undefined;
    const hello = parseHello(m);
    out.push({ client: A, server: B, ...(hello ? { hello } : { incomplete: true }), serverHello: sm ? parseHello(sm) ?? undefined : undefined, ...starttls });
  }
  return out;
}
// ───── QUIC : paquets Initial (RFC 9001 pour la version 1, RFC 9369 pour la version 2). Leur protection dérive de
// l'identifiant de connexion choisi par le client, en clair : tout observateur peut la lever (c'est voulu par le
// protocole). On y lit le ClientHello, pour son empreinte JA4 « q ».
const QUIC: Record<number, { salt: string; label: string; initial: number }> = {
  0x00000001: { salt: '38762cf7f55934b34d179ae6a4c80cadccbb7f0a', label: 'quic', initial: 0 },
  0x6b3343cf: { salt: '0dede3def700a6db819381be6e269dcbf9bd2ed9', label: 'quicv2', initial: 1 },
};
const hmac = (k: Buffer, d: Buffer) => createHmac('sha256', k).update(d).digest();
/** HKDF-Expand-Label de TLS 1.3, pour une sortie de 32 octets au plus (un seul bloc HMAC). */
const expandLabel = (secret: Buffer, label: string, len: number) => { const l = Buffer.from(`tls13 ${label}`); return hmac(secret, Buffer.concat([Buffer.from([len >> 8, len & 255, l.length]), l, Buffer.from([0, 1])])).subarray(0, len); };
export interface QuicKeys { key: Buffer; iv: Buffer; hp: Buffer }
export function quicInitialKeys(dcid: Buffer, version = 1, server = false): QuicKeys | null {
  const v = QUIC[version];
  if (!v) return null;
  const secret = expandLabel(hmac(Buffer.from(v.salt, 'hex'), dcid), server ? 'server in' : 'client in', 32);
  return { key: expandLabel(secret, `${v.label} key`, 16), iv: expandLabel(secret, `${v.label} iv`, 12), hp: expandLabel(secret, `${v.label} hp`, 16) };
}
const varint = (b: Buffer, p: number): [number, number] => { if (p >= b.length) throw new RangeError('varint'); const n = 1 << (b[p] >> 6); let v = b[p] & 0x3f; for (let i = 1; i < n; i++) v = v * 256 + b[p + i]; return [v, p + n]; };
/** Paquet Initial en tête d'un datagramme : identifiant de destination, version, charge déchiffrée (ou null si
 *  l'authentification échoue) et taille du paquet (d'autres peuvent suivre dans le même datagramme). */
export function quicInitial(d: Buffer, keysFor: (dcid: Buffer, version: number) => QuicKeys | null): { dcid: Buffer; version: number; payload: Buffer | null; size: number } | null {
  try {
    if (d.length < 7 || !(d[0] & 0x80)) return null;
    const version = d.readUInt32BE(1), v = QUIC[version];
    if (!v || ((d[0] >> 4) & 3) !== v.initial) return null;
    let p = 5;
    const dl = d[p++], dcid = d.subarray(p, p + dl);
    p += dl;
    p += 1 + d[p];
    let n: number;
    [n, p] = varint(d, p);
    p += n;
    [n, p] = varint(d, p);
    const pnOff = p, end = pnOff + n;
    if (end > d.length || n < 20) return null;
    const k = keysFor(dcid, version);
    if (!k) return { dcid, version, payload: null, size: end };
    const ecb = createCipheriv('aes-128-ecb', k.hp, null).setAutoPadding(false), mask = ecb.update(d.subarray(pnOff + 4, pnOff + 20));
    const first = d[0] ^ (mask[0] & 0x0f), pnl = (first & 3) + 1, hdr = Buffer.from(d.subarray(0, pnOff + pnl));
    hdr[0] = first;
    let pn = 0;
    for (let i = 0; i < pnl; i++) { hdr[pnOff + i] ^= mask[1 + i]; pn = pn * 256 + hdr[pnOff + i]; }
    const nonce = Buffer.from(k.iv);
    for (let i = 0; i < 4; i++) nonce[11 - i] ^= (pn >>> (8 * i)) & 255;
    const dc = createDecipheriv('aes-128-gcm', k.key, nonce);
    dc.setAAD(hdr);
    dc.setAuthTag(d.subarray(end - 16, end));
    try { return { dcid, version, payload: Buffer.concat([dc.update(d.subarray(pnOff + pnl, end - 16)), dc.final()]), size: end }; } catch { return { dcid, version, payload: null, size: end }; }
  } catch { return null; }
}
/** Trames CRYPTO d'une charge Initial (PADDING, PING, ACK, CONNECTION_CLOSE sautés). */
export function cryptoFrames(b: Buffer): { off: number; data: Buffer }[] {
  const out: { off: number; data: Buffer }[] = [];
  try {
    for (let p = 0, x = 0; p < b.length;) {
      const t = b[p];
      if (t === 0x00 || t === 0x01) { p++; continue; }
      if (t === 0x06) { let o: number, l: number; [o, p] = varint(b, p + 1); [l, p] = varint(b, p); out.push({ off: o, data: b.subarray(p, p + l) }); p += l; continue; }
      if (t === 0x02 || t === 0x03) {
        let ranges: number;
        [x, p] = varint(b, p + 1); [x, p] = varint(b, p); [ranges, p] = varint(b, p); [x, p] = varint(b, p);
        for (let i = 0; i < ranges; i++) { [x, p] = varint(b, p); [x, p] = varint(b, p); }
        if (t === 0x03) for (let i = 0; i < 3; i++) [x, p] = varint(b, p);
        continue;
      }
      if (t === 0x1c) { let l: number; [x, p] = varint(b, p + 1); [x, p] = varint(b, p); [l, p] = varint(b, p); p += l; continue; }
      break;
    }
  } catch { /* trame tronquée : ce qui précède suffit */ }
  return out;
}
/** Connexions QUIC d'une capture : ClientHello reconstitué depuis les trames CRYPTO des paquets Initial du client
 *  (sur plusieurs paquets, dans le désordre, comme le fait Chrome), avec les clés dérivées du premier identifiant. */
export function quicSessions(ps: Pkt[]): TlsSession[] {
  const by = new Map<string, { client: string; server: string; keys: QuicKeys | null; version: number; crypto: { off: number; data: Buffer }[]; bad: number }>();
  for (const p of ps) {
    const d = p.payload;
    if (p.sport === undefined || p.seq !== undefined || !d || d.length < 7 || !(d[0] & 0x80)) continue;
    const A = `${p.src}:${p.sport}`, B = `${p.dst}:${p.dport}`;
    let s = by.get(`${A}|${B}`);
    if (!s && by.has(`${B}|${A}`)) continue; // paquet du serveur
    for (let o = 0; o + 7 <= d.length;) {
      const part = d.subarray(o), q = quicInitial(part, (dcid, version) => { if (!s) by.set(`${A}|${B}`, (s = { client: A, server: B, keys: quicInitialKeys(dcid, version), version, crypto: [], bad: 0 })); return s.keys; });
      if (!q) break;
      if (q.payload && s) s.crypto.push(...cryptoFrames(q.payload)); else if (s) s.bad++;
      o += q.size;
    }
  }
  const out: TlsSession[] = [];
  for (const s of by.values()) {
    const parts = s.crypto.sort((x, y) => x.off - y.off), buf: Buffer[] = [];
    let at = 0;
    for (const c of parts) { if (c.off > at) break; if (c.off + c.data.length <= at) continue; buf.push(c.data.subarray(at - c.off)); at = c.off + c.data.length; }
    const all = Buffer.concat(buf), n = all.length >= 4 && all[0] === 1 ? all.readUIntBE(1, 3) : -1;
    const hello = n >= 0 && all.length >= 4 + n ? parseHello(all.subarray(0, 4 + n)) ?? undefined : undefined;
    if (hello || s.crypto.length || s.bad) out.push({ client: s.client, server: s.server, hello, quic: s.version === 1 ? 'QUIC v1' : 'QUIC v2', ...(hello ? {} : { incomplete: true }) });
  }
  return out;
}
/** Noms des suites TLS les plus courantes (IANA). */
export const SUITES: Record<number, string> = {
  0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256', 0x1304: 'TLS_AES_128_CCM_SHA256',
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256', 0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 0xc013: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', 0xc014: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
  0xc009: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA', 0xc00a: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA', 0xc027: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 0xc028: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384',
  0x009c: 'TLS_RSA_WITH_AES_128_GCM_SHA256', 0x009d: 'TLS_RSA_WITH_AES_256_GCM_SHA384', 0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA', 0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA', 0x003c: 'TLS_RSA_WITH_AES_128_CBC_SHA256',
  0x009e: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256', 0x009f: 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384', 0x000a: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', 0x0005: 'TLS_RSA_WITH_RC4_128_SHA', 0x0004: 'TLS_RSA_WITH_RC4_128_MD5',
  0x00ff: 'TLS_EMPTY_RENEGOTIATION_INFO_SCSV', 0x5600: 'TLS_FALLBACK_SCSV',
};
export const TLS_NAMES: Record<number, string> = { 0x0304: 'TLS 1.3', 0x0303: 'TLS 1.2', 0x0302: 'TLS 1.1', 0x0301: 'TLS 1.0', 0x0300: 'SSL 3.0' };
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
