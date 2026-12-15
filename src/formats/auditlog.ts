// Audit logs read offline: auditd (Linux, raw and enriched formats) and Kubernetes (audit.k8s.io, JSON lines
// or EventList). The records of one event are grouped (serial number, auditID): nothing is counted
// twice. Each list is bounded by “rows” and what is not shown is counted.
import { SYSCALL_TABLES } from '../native/syscalltab.ts';

const ARCH: Record<string, string> = { c000003e: 'linux-x86_64', '40000003': 'linux-i386', c00000b7: 'linux-arm64', '40000028': 'linux-arm', c00000f3: 'linux-riscv64', c0000102: 'linux-loongarch64', '00000008': 'linux-mips-o32', '40000008': 'linux-mips-o32', '80000008': 'linux-mips-n64', c0000008: 'linux-mips-n64', '80000015': 'linux-ppc64', c0000015: 'linux-ppc64', '00000014': 'linux-ppc32' };
const ARCH_NAME: Record<string, string> = { c000003e: 'x86_64', '40000003': 'i386', c00000b7: 'aarch64', '40000028': 'arm', c00000f3: 'riscv64', c0000102: 'loongarch64', '00000008': 'mips', '40000008': 'mipsel', '80000008': 'mips64', c0000008: 'mips64el', '80000015': 'ppc64', c0000015: 'ppc64le', '00000014': 'ppc' };
const tables = new Map<string, string[]>();
function syscallName(arch: string, nr: number): string {
  const key = ARCH[arch.toLowerCase().padStart(8, '0')], t = key ? SYSCALL_TABLES[key] : undefined;
  if (!t) return `#${nr}`;
  let l = tables.get(key!); if (!l) { l = t.names.split(','); tables.set(key!, l); }
  return l[nr - t.base] || `#${nr}`;
}
const UNSET = '4294967295';
/** Fields that auditd writes in hexadecimal when they contain spaces, quotes or control characters. */
const ENCODED = /^(comm|exe|name|cwd|proctitle|acct|path|ocomm|data|key|grp|old_root|root_dir|a\d+|a\d+\[\d+\])$/;
const unhex = (v: string, sep = ' ') => Buffer.from(v, 'hex').toString('utf8').replace(/(?<!\0)\0+$/, '').replace(/\0/g, sep);
/** key=value pairs of a record (values in double quotes, single quotes, or bare). */
function fields(s: string): Record<string, string> {
  const out: Record<string, string> = {}, re = /(?<![\w\[\]-])([\w\[\]-]+)=("[^"]*"|'[^']*'|\S*)/g;
  for (let m; (m = re.exec(s));) {
    const k = m[1], raw = m[2];
    if (raw.startsWith('"')) out[k] = raw.slice(1, -1);
    else if (raw.startsWith("'")) { const inner = raw.slice(1, -1); out[k] = inner; Object.assign(out, Object.fromEntries(Object.entries(fields(inner)).filter(([x]) => !(x in out)))); }
    else out[k] = ENCODED.test(k) && /^([0-9A-F]{2})+$/.test(raw) && raw.length >= 2 ? unhex(raw, k === 'proctitle' ? ' ' : '␀') : raw === '(null)' ? '' : raw;
  }
  return out;
}
/** Address of a sockaddr structure in hexadecimal (AF_INET, AF_INET6, AF_UNIX). */
function sockaddr(h: string): string | null {
  const b = Buffer.from(h, 'hex');
  if (b.length < 2) return null;
  const fam = b.readUInt16LE(0);
  if (fam === 2 && b.length >= 8) return `${b[4]}.${b[5]}.${b[6]}.${b[7]}:${b.readUInt16BE(2)}`;
  if (fam === 10 && b.length >= 24) { const a = Array.from({ length: 8 }, (_, i) => b.readUInt16BE(8 + 2 * i).toString(16)).join(':').replace(/(^|:)0(:0)+(:|$)/, '::'); return `[${a}]:${b.readUInt16BE(2)}`; }
  if (fam === 1) return `unix:${b.subarray(2).toString('utf8').replace(/\0[\s\S]*$/, '') || '(anonymous)'}`;
  if (fam === 16) return 'netlink';
  return `family ${fam}`;
}
const iso = (t: number) => new Date(t * 1000).toISOString().replace('.000Z', 'Z');
const top = (m: Map<string, number>, n = 20) => Object.fromEntries([...m].sort((a, b) => b[1] - a[1]).slice(0, n));
const inc = (m: Map<string, number>, k: string, n = 1) => m.set(k, (m.get(k) ?? 0) + n);
const SENSITIVE = new Set(['ptrace', 'init_module', 'finit_module', 'delete_module', 'kexec_load', 'kexec_file_load', 'bpf', 'mount', 'umount2', 'pivot_root', 'chroot', 'setns', 'unshare', 'memfd_create', 'process_vm_writev', 'process_vm_readv', 'personality', 'keyctl', 'add_key', 'perf_event_open']);

export const isAuditd = (t: string) => /^(node=\S+ )?type=[A-Z_0-9]+ msg=audit\(\d+\.\d+:\d+\):/m.test(t);
export function auditd(text: string, rows = 50): any {
  interface Ev { t: number; serial: string; node: string; recs: { type: string; f: Record<string, string>; raw: string }[] }
  const evs = new Map<string, Ev>(), types = new Map<string, number>(), nodes = new Set<string>();
  let lines = 0, bad = 0, recs = 0, noTime = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    lines++;
    // “msg=audit(t:n):”; the daemon messages (DAEMON_*) have no final colon
    const m = line.match(/^(?:node=(\S+) )?type=([A-Z_0-9]+(?:\[\d+\])?) msg=audit\((\d+)\.(\d+):(\d+)\):? ?(.*)$/);
    if (!m) { const u = line.match(/^(?:node=\S+ )?type=([A-Z_0-9]+(?:\[\d+\])?) msg=\?/); if (u) { noTime++; inc(types, u[1]); } else bad++; continue; }
    recs++;
    const [, node = '', type, sec, ms, serial, rest] = m, raw = rest.split('\x1d')[0], f = fields(raw);
    // Enriched format: interpreted fields in upper case after the GS separator
    const enr = rest.includes('\x1d') ? fields(rest.split('\x1d')[1]) : {};
    for (const [k, v] of Object.entries(enr)) f[`_${k}`] = v;
    if (node) nodes.add(node);
    inc(types, type);
    const key = `${node}|${serial}`;
    let e = evs.get(key);
    if (!e) { e = { t: Number(sec) + Number(ms) / 1000, serial, node, recs: [] }; evs.set(key, e); }
    e.recs.push({ type, f, raw: rest });
  }
  const list = [...evs.values()].sort((a, b) => a.t - b.t);
  const cmds: any[] = [], auth: any[] = [], failedBy = new Map<string, number>(), failAcct = new Map<string, number>(), failAddr = new Map<string, number>(), keys = new Map<string, number>();
  const net: any[] = [], avc: any[] = [], anom: any[] = [], conf: any[] = [], sensitiveCalls: any[] = [], elev: any[] = [], users = new Map<string, number>(), exes = new Map<string, number>();
  let authOk = 0, authKo = 0, sysFail = 0;
  for (const e of list) {
    const get = (t: string) => e.recs.find((r) => r.type === t)?.f, sc = get('SYSCALL'), date = iso(e.t);
    if (sc) {
      const name = sc.arch ? syscallName(sc.arch, Number(sc.syscall)) : sc._SYSCALL || `#${sc.syscall}`, who = sc._AUID || (sc.auid === UNSET ? '(none)' : sc.auid);
      inc(users, who); if (sc.exe) inc(exes, sc.exe);
      if (sc.key) for (const k of sc.key.split('\x01')) if (k) inc(keys, k);
      if (sc.success === 'no') { sysFail++; inc(failedBy, `${name} ← ${sc.exe ?? sc.comm ?? '?'} (${sc._EXIT || sc.exit})`); }
      if (SENSITIVE.has(name)) sensitiveCalls.push({ date, call: name, exe: sc.exe, user: who, uid: sc.uid, result: sc.success === 'no' ? `failed ${sc._EXIT || sc.exit}` : 'success' });
      if (sc.auid && sc.auid !== UNSET && sc.euid === '0' && sc.auid !== '0' && sc.uid !== sc.auid) elev.push({ date, user: who, exe: sc.exe, call: name });
      const sa = get('SOCKADDR');
      if (sa?.saddr && /^(connect|bind|sendto|sendmsg|accept|accept4)$/.test(name)) net.push({ date, call: name, address: sockaddr(sa.saddr), exe: sc.exe, result: sc.success === 'no' ? `failed ${sc._EXIT || sc.exit}` : 'success' });
    }
    // Executed command: EXECVE (arguments, long arguments split into aN[k]), with the system call when present
    const ex = get('EXECVE');
    if (ex) {
      const argc = Number(ex.argc ?? 0), args: string[] = [];
      for (let i = 0; i < Math.min(argc, 256); i++) { if (ex[`a${i}`] !== undefined) args.push(ex[`a${i}`]); else if (ex[`a${i}_len`] !== undefined) { let s = ''; for (let k = 0; ex[`a${i}[${k}]`] !== undefined; k++) s += ex[`a${i}[${k}]`]; args.push(s); } }
      const who = sc ? sc._AUID || (sc.auid === UNSET ? '(none)' : sc.auid) : undefined;
      cmds.push({ date, ...(sc ? { user: who, uid: sc.uid, euid: sc.euid, exe: sc.exe, result: sc.success === 'no' ? `failed ${sc._EXIT || sc.exit}` : 'success', ...(sc.key ? { key: sc.key } : {}) } : {}), command: args.join(' ') || get('PROCTITLE')?.proctitle, ...(get('CWD')?.cwd ? { directory: get('CWD')!.cwd } : {}) });
    }
    for (const r of e.recs) {
      if (/^USER_(LOGIN|AUTH|ERR)$/.test(r.type) || (r.type === 'USER_ACCT' && r.f.res === 'failed')) {
        const ok = r.f.res === 'success';
        ok ? authOk++ : authKo++;
        if (!ok) { inc(failAcct, r.f.acct || r.f.id || '(unknown)'); inc(failAddr, r.f.addr && r.f.addr !== '?' ? r.f.addr : r.f.hostname || '?'); }
        auth.push({ date, type: r.type, operation: r.f.op, account: r.f.acct || r.f.id, address: r.f.addr, terminal: r.f.terminal, exe: r.f.exe, result: ok ? 'success' : 'failed' });
      } else if (r.type === 'AVC') {
        const m = r.raw.match(/avc:\s+(denied|granted)\s+\{([^}]*)\}/) ?? Object.values(r.f).join(' ').match(/(denied|granted)\s+\{([^}]*)\}/);
        avc.push({ date, decision: m?.[1] === 'granted' ? 'granted' : 'denied', permissions: m?.[2]?.trim(), comm: r.f.comm, name: r.f.name, source: r.f.scontext, target: r.f.tcontext, class: r.f.tclass });
      } else if (r.type.startsWith('ANOM_')) anom.push({ date, type: r.type, comm: r.f.comm, exe: r.f.exe, signal: r.f.sig });
      else if (r.type === 'CONFIG_CHANGE' || /^DAEMON_/.test(r.type) || r.type === 'SYSTEM_SHUTDOWN' || r.type === 'SYSTEM_BOOT') conf.push({ date, type: r.type, ...(r.f.op ? { operation: r.f.op } : {}), ...(r.f.key ? { key: r.f.key } : {}), ...(r.f.list ? { list: r.f.list } : {}), ...(r.f.res ? { result: r.f.res } : {}) });
    }
  }
  const cut = (l: any[]) => (l.length > rows ? { first: l.slice(0, rows), not_shown: l.length - rows } : l);
  return {
    format: 'Linux audit log (auditd)', lines: lines, records: recs, events: list.length, ...(noTime ? { records_without_timestamp: noTime } : {}), ...(bad ? { unreadable_lines: bad } : {}),
    ...(list.length ? { period: { start: iso(list[0].t), end: iso(list[list.length - 1].t) } } : {}), ...(nodes.size ? { machines: [...nodes] } : {}),
    architectures: [...new Set(list.flatMap((e) => e.recs.filter((r) => r.type === 'SYSCALL' && r.f.arch).map((r) => ARCH_NAME[r.f.arch.toLowerCase()] ?? r.f.arch)))],
    types: top(types, 100), users: top(users), executables: top(exes),
    commands: cut(cmds), authentications: { succeeded: authOk, failed: authKo, failures_by_account: top(failAcct), failures_by_address: top(failAddr), detail: cut(auth) },
    failed_calls: { total: sysFail, by_call: top(failedBy, 30) }, ...(keys.size ? { rule_keys: top(keys, 50) } : {}),
    ...(net.length ? { network: cut(net) } : {}), ...(sensitiveCalls.length ? { sensitive_calls: cut(sensitiveCalls) } : {}), ...(elev.length ? { elevations: cut(elev) } : {}),
    ...(avc.length ? { selinux: cut(avc) } : {}), ...(anom.length ? { kernel_anomalies: cut(anom) } : {}), ...(conf.length ? { configuration: cut(conf) } : {}),
  };
}

// ---------- Kubernetes ----------
const K8S_HEAD = /"apiVersion"\s*:\s*"audit\.k8s\.io\/|"@type"\s*:\s*"type\.googleapis\.com\/google\.cloud\.audit\.AuditLog"[\s\S]{0,4000}"serviceName"\s*:\s*"k8s\.io"|"category"\s*:\s*"kube-audit(-admin)?"/;
export const isK8sAudit = (t: string) => K8S_HEAD.test(t.slice(0, 8000));
const STAGE: Record<string, number> = { ResponseComplete: 4, Panic: 3, ResponseStarted: 2, RequestReceived: 1 };
/** gRPC code of GKE logs → equivalent HTTP code (0 OK, 7 denied, 16 unauthenticated, 5 not found…). */
const GRPC: Record<number, number> = { 0: 200, 3: 400, 5: 404, 6: 409, 7: 403, 9: 400, 13: 500, 14: 503, 16: 401 };
/** Native audit event, or wrapped: AKS (properties.log), GKE (protoPayload AuditLog), CloudWatch (message). */
function k8sEvent(j: any): { e: any; source: string } | null {
  if (j?.kind === 'Event' && /^audit\.k8s\.io\//.test(j.apiVersion ?? '')) return { e: j, source: 'native' };
  const inner = j?.properties?.log ?? j?.message ?? j?.log ?? j?.['@message'];
  if (inner) { let x = inner; if (typeof x === 'string') { try { x = JSON.parse(x); } catch { x = null; } } if (x?.kind === 'Event') return { e: x, source: j?.properties ? 'AKS' : 'wrapped' }; }
  const p = j?.protoPayload;
  if (p?.['@type'] === 'type.googleapis.com/google.cloud.audit.AuditLog' && p.serviceName === 'k8s.io') {
    const m = String(p.methodName ?? ''), verb = m.split('.').pop(), code = p.status?.code !== undefined ? GRPC[p.status.code] ?? 500 : 200;
    return { e: { auditID: j.insertId ?? j.operation?.id, stage: 'ResponseComplete', verb, requestURI: p.resourceName, user: { username: p.authenticationInfo?.principalEmail }, sourceIPs: p.requestMetadata?.callerIp ? [p.requestMetadata.callerIp] : [], userAgent: p.requestMetadata?.callerSuppliedUserAgent, objectRef: { resource: m.match(/^io\.k8s\.(?:[\w-]+\.)*?v\d\w*\.([\w-]+)\.\w+$/)?.[1] ?? p.resourceName }, responseStatus: { code, message: p.status?.message }, stageTimestamp: j.timestamp ?? j.receiveTimestamp, annotations: p.authorizationInfo?.some((a: any) => a.granted === false) ? { 'authorization.k8s.io/decision': 'forbid' } : {} }, source: 'GKE' };
  }
  return null;
}
/**
 * Target object inferred from the URI when the event has no objectRef: /api/v1[/namespaces/ns]/resource[/name[/sub]]
 * or /apis/group/version/…; URIs outside the API (/healthz, /metrics…) have none.
 */
function uriRef(uri?: string): any {
  const p = String(uri ?? '').split('?')[0].split('/').filter(Boolean);
  let i: number, group = '';
  if (p[0] === 'api' && p.length >= 3) i = 2; else if (p[0] === 'apis' && p.length >= 4) { group = p[1]; i = 3; } else return undefined;
  let namespace: string | undefined;
  if (p[i] === 'namespaces' && p.length > i + 2) { namespace = p[i + 1]; i += 2; }
  return { resource: p[i], ...(namespace ? { namespace } : {}), ...(p[i + 1] ? { name: p[i + 1] } : {}), ...(p[i + 2] ? { subresource: p[i + 2] } : {}), ...(group ? { apiGroup: group } : {}) };
}
export function k8sAudit(text: string, rows = 50): any {
  const raw: any[] = [], sources = new Map<string, number>();
  let bad = 0, foreign = 0;
  const t = text.trim(), take = (j: any) => { const r = k8sEvent(j); if (r) { raw.push(r.e); inc(sources, r.source); } else foreign++; };
  if (t.startsWith('{') && /"kind"\s*:\s*"EventList"/.test(t.slice(0, 400))) { try { for (const x of JSON.parse(t).items ?? []) take(x); } catch { bad++; } }
  else for (const l of t.split(/\r?\n/)) { const s = l.trim(); if (!s) continue; try { const j = JSON.parse(s); if (j.kind === 'EventList') for (const x of j.items ?? []) take(x); else take(j); } catch { bad++; } }
  // One request: same auditID, same verb, same URI; the most advanced stage is kept (RequestReceived and
  // ResponseComplete count only once)
  const by = new Map<string, any>();
  let noId = 0;
  for (const e of raw) { const id = e.auditID ? `${e.auditID}|${e.verb}|${e.requestURI}` : `no-id-${noId++}`, p = by.get(id); if (!p || (STAGE[e.stage] ?? 0) > (STAGE[p.stage] ?? 0)) by.set(id, e); }
  const evs = [...by.values()].sort((a, b) => String(a.stageTimestamp ?? a.requestReceivedTimestamp).localeCompare(String(b.stageTimestamp ?? b.requestReceivedTimestamp)));
  const verbs = new Map<string, number>(), res = new Map<string, number>(), users = new Map<string, number>(), ips = new Map<string, number>(), agents = new Map<string, number>(), levels = new Map<string, number>(), codes = new Map<string, number>();
  const denied: any[] = [], execs: any[] = [], secrets: any[] = [], anon: any[] = [], priv: any[] = [], rbac: any[] = [];
  const objName = (o: any) => (o ? `${o.namespace ? `${o.namespace}/` : ''}${o.resource ?? ''}${o.subresource ? `/${o.subresource}` : ''}${o.name ? ` ${o.name}` : ''}` : '');
  for (const e of evs) {
    const u = e.user?.username ?? '(unknown)', o = e.objectRef ?? uriRef(e.requestURI), code = e.responseStatus?.code, date = e.stageTimestamp ?? e.requestReceivedTimestamp;
    inc(verbs, e.verb ?? '?'); inc(res, o?.resource ? `${o.apiGroup ? `${o.apiGroup}/` : ''}${o.resource}${o.subresource ? `/${o.subresource}` : ''}` : e.requestURI?.split('?')[0] ?? '?'); inc(users, u); if (e.level) inc(levels, e.level);
    for (const ip of e.sourceIPs ?? []) inc(ips, ip);
    if (e.userAgent) inc(agents, e.userAgent.split(' ')[0]);
    if (code) inc(codes, String(code));
    const decision = e.annotations?.['authorization.k8s.io/decision'];
    if (code === 401 || code === 403 || decision === 'forbid') denied.push({ date, user: u, verb: e.verb, object: objName(o) || e.requestURI, code, reason: e.annotations?.['authorization.k8s.io/reason'] || e.responseStatus?.message || e.responseStatus?.reason });
    if (o?.resource === 'pods' && /^(exec|attach|portforward)$/.test(o.subresource ?? '')) { const q = new URLSearchParams((e.requestURI ?? '').split('?')[1] ?? ''); execs.push({ date, user: u, pod: `${o.namespace}/${o.name}`, action: o.subresource, ...(q.getAll('command').length ? { command: q.getAll('command').join(' ') } : {}), ...(q.get('container') ? { container: q.get('container') } : {}), code }); }
    if (o?.resource === 'secrets' && e.verb !== 'watch') secrets.push({ date, user: u, verb: e.verb, secret: objName(o), code });
    if (u === 'system:anonymous' || (e.user?.groups ?? []).includes('system:unauthenticated')) anon.push({ date, verb: e.verb, uri: e.requestURI, code, addresses: e.sourceIPs });
    if (/^(clusterrolebindings|rolebindings|clusterroles|roles)$/.test(o?.resource ?? '') && /^(create|update|patch|delete)$/.test(e.verb)) rbac.push({ date, user: u, verb: e.verb, object: objName(o), code });
    const spec = e.requestObject?.spec;
    if (o?.resource === 'pods' && e.verb === 'create' && spec) {
      const why = [spec.hostPID && 'hostPID', spec.hostNetwork && 'hostNetwork', spec.hostIPC && 'hostIPC', ...(spec.containers ?? []).flatMap((c: any) => [c.securityContext?.privileged && `${c.name} privileged`, c.securityContext?.allowPrivilegeEscalation && `${c.name} privilege escalation allowed`, ...(c.securityContext?.capabilities?.add ?? []).map((x: string) => `${c.name} +${x}`)]), ...(spec.volumes ?? []).filter((v: any) => v.hostPath).map((v: any) => `hostPath ${v.hostPath.path}`)].filter(Boolean);
      if (why.length) priv.push({ date, user: u, pod: objName(o), reasons: why, code });
    }
  }
  const cut = (l: any[]) => (l.length > rows ? { first: l.slice(0, rows), not_shown: l.length - rows } : l);
  const first = evs[0], last = evs[evs.length - 1];
  return {
    format: 'Kubernetes audit log', records: raw.length, requests: evs.length, ...(raw.length > evs.length ? { grouped_steps: raw.length - evs.length } : {}), sources: top(sources), ...(foreign ? { objects_outside_audit: foreign } : {}), ...(bad ? { unreadable_lines: bad } : {}),
    ...(evs.length ? { period: { start: first.stageTimestamp ?? first.requestReceivedTimestamp, end: last.stageTimestamp ?? last.requestReceivedTimestamp } } : {}),
    levels: top(levels), verbs: top(verbs, 30), resources: top(res, 40), users: top(users, 30), addresses: top(ips, 30), clients: top(agents, 20), codes: top(codes, 30),
    denials: cut(denied), pod_executions: cut(execs), secret_access: cut(secrets), anonymous_access: cut(anon), privileged_pods: cut(priv), rbac_changes: cut(rbac),
  };
}
