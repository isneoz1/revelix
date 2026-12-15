// HTTP captures from other tools, converted to HAR: mitmproxy, Fiddler (SAZ); QUIC/HTTP3 qlog traces.
import { cutList, cutText, topCounts } from '../util/cut.ts';

/** tnetstring (format of mitmproxy flow files). */
function tnet(b: Buffer, p: number): [any, number] {
  const c = b.indexOf(0x3a, p);
  if (c < 0 || c - p > 12) throw new Error('invalid tnetstring');
  const n = Number(b.toString('latin1', p, c));
  if (!Number.isInteger(n) || c + 1 + n >= b.length) throw new Error('truncated tnetstring');
  const d = b.subarray(c + 1, c + 1 + n), t = b[c + 1 + n], next = c + 2 + n;
  switch (t) {
    case 0x2c: return [Buffer.from(d), next]; // ,
    case 0x3b: return [d.toString('utf8'), next]; // ;
    case 0x23: return [Number(d.toString('latin1')), next]; // #
    case 0x5e: return [Number(d.toString('latin1')), next]; // ^
    case 0x21: return [d.toString('latin1') === 'true', next]; // !
    case 0x7e: return [null, next]; // ~
    case 0x5d: { const l: any[] = []; for (let q = 0; q < d.length;) { const [v, z] = tnet(d, q); l.push(v); q = z; } return [l, next]; }
    case 0x7d: { const o: any = {}; for (let q = 0; q < d.length;) { const [k, z] = tnet(d, q), [v, y] = tnet(d, z); o[Buffer.isBuffer(k) ? k.toString('utf8') : String(k)] = v; q = y; } return [o, next]; }
    default: throw new Error(`tnetstring: unknown type ${t}`);
  }
}
export const isMitm = (b: Uint8Array): boolean => { const s = Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 4096)).toString('latin1'); return /^\d{2,9}:/.test(s) && /(?<!\d)\d+:(version|intercepted|client_conn|server_conn|request|type);/.test(s) || (/^\d{2,9}:/.test(s) && /(?<!\d)\d+:(version|intercepted|client_conn|server_conn),/.test(s)); };
const S = (v: any): string => (Buffer.isBuffer(v) ? v.toString('utf8') : v === null || v === undefined ? '' : String(v));
const heads = (l: any): { name: string; value: string }[] => (Array.isArray(l) ? l.map((h) => ({ name: S(h[0]), value: S(h[1]) })) : []);
const hget = (l: { name: string; value: string }[], k: string) => l.find((h) => h.name.toLowerCase() === k)?.value;

export function mitmFlows(b: Buffer): any {
  const entries: any[] = [], other: any[] = [];
  for (let p = 0; p < b.length;) {
    let f: any;
    try { [f, p] = tnet(b, p); } catch { break; }
    const q = f.request, r = f.response;
    if (!q) { other.push({ type: S(f.type), client: f.client_conn?.address?.map?.(S).join(':') ?? '', server: f.server_conn?.address?.map?.(S).join(':') ?? '', messages: f.messages?.length ?? 0 }); continue; }
    const rh = heads(q.headers), sh = heads(r?.headers), host = S(q.host) || S(q.authority), port = Number(q.port) || 0, scheme = S(q.scheme) || 'http';
    const url = `${scheme}://${host}${port && !((scheme === 'https' && port === 443) || (scheme === 'http' && port === 80)) ? ':' + port : ''}${S(q.path)}`;
    entries.push({ startedDateTime: q.timestamp_start ? new Date(q.timestamp_start * 1000).toISOString() : '', time: r?.timestamp_end && q.timestamp_start ? (r.timestamp_end - q.timestamp_start) * 1000 : 0, request: { method: S(q.method), url, httpVersion: S(q.http_version), headers: rh, postData: q.content?.length ? { mimeType: hget(rh, 'content-type') ?? '', text: cutText(S(q.content), 200_000) } : undefined }, response: r ? { status: Number(r.status_code), statusText: S(r.reason), headers: sh, content: { size: r.content?.length ?? 0, mimeType: hget(sh, 'content-type') ?? '', text: cutText(S(r.content), 200_000) } } : { status: 0, headers: [], content: { size: 0, mimeType: '' } } });
    if (f.websocket) other.push({ type: 'websocket', url, messages: f.websocket.messages?.length ?? 0 });
  }
  if (!entries.length && !other.length) throw new Error('Unreadable mitmproxy capture');
  return { log: { version: '1.2', creator: { name: 'mitmproxy', version: '' }, entries }, others: other };
}

/** Raw HTTP message (SAZ): first line, headers, body. */
function message(b: Buffer): { first: string; headers: { name: string; value: string }[]; body: Buffer } {
  let e = b.indexOf('\r\n\r\n');
  if (e < 0) e = b.length;
  const l = b.toString('latin1', 0, e).split('\r\n');
  return { first: l[0] ?? '', headers: l.slice(1).map((s) => { const i = s.indexOf(':'); return { name: s.slice(0, i).trim(), value: s.slice(i + 1).trim() }; }).filter((h) => h.name), body: b.subarray(Math.min(b.length, e + 4)) };
}
export function sazSessions(files: Map<string, () => Buffer>): any {
  const ids = [...files.keys()].map((k) => k.match(/^raw[\\/](\d+)_c\.txt$/i)?.[1]).filter((v): v is string => !!v).sort((a, b) => Number(a) - Number(b));
  const get = (re: RegExp) => { const k = [...files.keys()].find((q) => re.test(q)); return k ? files.get(k)!() : undefined; };
  const entries = ids.map((id) => {
    const c = message(get(new RegExp(`^raw[\\\\/]${id}_c\\.txt$`, 'i'))!), sb = get(new RegExp(`^raw[\\\\/]${id}_s\\.txt$`, 'i')), s = sb?.length ? message(sb) : null, [m, u, v] = c.first.split(' '), meta = get(new RegExp(`^raw[\\\\/]${id}_m\\.xml$`, 'i'))?.toString('utf8') ?? '', host = hget(c.headers, 'host') ?? '';
    const t0 = meta.match(/ClientBeginRequest="([^"]+)"/)?.[1], t1 = meta.match(/ClientDoneResponse="([^"]+)"/)?.[1];
    return { startedDateTime: t0 ?? '', time: t0 && t1 ? Math.max(0, Date.parse(t1) - Date.parse(t0)) : 0, _process: meta.match(/N="x-processinfo" V="([^"]+)"/)?.[1], request: { method: m, url: /^https?:/i.test(u ?? '') ? u : m === 'CONNECT' ? `https://${u}/` : `http://${host}${u ?? ''}`, httpVersion: v ?? '', headers: c.headers, postData: c.body.length ? { mimeType: hget(c.headers, 'content-type') ?? '', text: cutText(c.body.toString('utf8'), 200_000) } : undefined }, response: s ? { status: Number(s.first.split(' ')[1]) || 0, statusText: s.first.split(' ').slice(2).join(' '), headers: s.headers, content: { size: s.body.length, mimeType: hget(s.headers, 'content-type') ?? '', text: cutText(s.body.toString('utf8'), 200_000) } } : { status: 0, headers: [], content: { size: 0, mimeType: '' } } };
  });
  if (!entries.length) throw new Error('SAZ archive without a session');
  return { log: { version: '1.2', creator: { name: 'Fiddler', version: '' }, entries } };
}

export const isQlog = (s: string): boolean => /"qlog_(version|format)"\s*:/.test(s.slice(0, 4000)) || (s.charCodeAt(0) === 0x1e && /"qlog/.test(s.slice(0, 4000)));
/** qlog (JSON, JSON-SEQ or NDJSON): QUIC connections, events, packets, frames, HTTP/3 requests. */
export function qlogSummary(s: string): any {
  let traces: any[] = [], head: any = {};
  if (s.charCodeAt(0) === 0x1e || /^\s*\{[^\n]*\}\s*\n\s*\{/.test(s)) {
    const l = s.split(/[\x1e\n]+/).map((x) => x.trim()).filter(Boolean).map((x) => { try { return JSON.parse(x); } catch { return null; } }).filter(Boolean);
    head = l[0] ?? {};
    traces = [{ ...(head.trace ?? {}), events: l.slice(1) }];
  } else { head = JSON.parse(s); traces = head.traces ?? (head.trace ? [head.trace] : []); }
  const out = traces.map((t: any) => {
    const fields: string[] = t.event_fields ?? [], ev = (t.events ?? []).map((e: any) => { if (Array.isArray(e)) { const o: any = {}; e.forEach((v: any, i: number) => { o[fields[i] ?? String(i)] = v; }); return { time: o.relative_time ?? o.time, name: `${o.category ?? ''}:${o.event ?? o.event_type ?? o.name ?? ''}`, data: o.data ?? {} }; } return { time: e.time, name: e.name ?? `${e.category}:${e.event}`, data: e.data ?? {} }; });
    const cnt = new Map<string, number>(), frames = new Map<string, number>(), pk = { sent: 0, received: 0, lost: 0, bytes_sent: 0, bytes_received: 0 }, reqs: any[] = [], closes: any[] = [], params: any[] = [], vers = new Set<string>(), alpn = new Set<string>();
    for (const e of ev) {
      cnt.set(e.name, (cnt.get(e.name) ?? 0) + 1);
      const d = e.data ?? {}, len = Number(d.raw?.length ?? d.packet_size ?? d.header?.packet_size ?? 0) || 0;
      if (/packet_sent$/.test(e.name)) { pk.sent++; pk.bytes_sent += len; }
      if (/packet_received$/.test(e.name)) { pk.received++; pk.bytes_received += len; }
      if (/packet_lost$/.test(e.name)) pk.lost++;
      for (const f of d.frames ?? []) { const k = `${/sent$/.test(e.name) ? '→' : '←'} ${f.frame_type ?? f.type}`; frames.set(k, (frames.get(k) ?? 0) + 1); if (/connection_close/.test(f.frame_type ?? '')) closes.push({ code: f.error_code ?? f.raw_error_code, reason: f.reason ?? f.reason_phrase ?? '' }); }
      const fr = d.frame;
      if (fr?.frame_type === 'headers' && Array.isArray(fr.headers)) { const g = (k: string) => fr.headers.find((h: any) => (h.name ?? h[0]) === k)?.value ?? fr.headers.find((h: any) => (h[0]) === k)?.[1]; reqs.push({ stream: d.stream_id ?? fr.stream_id, direction: /created$|sent$/.test(e.name) ? 'sent' : 'received', method: g(':method'), url: g(':path') ? `${g(':scheme') ?? 'https'}://${g(':authority') ?? ''}${g(':path')}` : undefined, status: g(':status') }); }
      if (/parameters_set$/.test(e.name)) { params.push(d); if (d.alpn) alpn.add(String(d.alpn)); }
      if (d.header?.version) vers.add(String(d.header.version));
      if (/version_information$/.test(e.name) && d.chosen_version) vers.add(String(d.chosen_version));
      if (/connection_closed$/.test(e.name)) closes.push(d);
    }
    const top = (m: Map<string, number>) => topCounts(m, 60);
    return { title: t.title, vantage_point: t.vantage_point?.type ?? t.vantage_point?.name, connection: t.common_fields?.ODCID ?? t.common_fields?.group_id ?? t.common_fields?.reference_time, versions: [...vers], alpn: [...alpn], events: ev.length, types: top(cnt), packets: pk, frames: top(frames), http3: cutList(reqs, 1000), parameters: cutList(params, 20), closes: cutList(closes, 50) };
  });
  return { format: `qlog ${head.qlog_version ?? ''} ${head.qlog_format ?? ''}`.trim(), title: head.title, traces: out };
}
