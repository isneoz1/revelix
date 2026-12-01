// Journaux d'audit lus hors ligne : auditd (Linux, formats brut et enrichi) et Kubernetes (audit.k8s.io, lignes JSON
// ou EventList). Les enregistrements d'un même événement sont regroupés (numéro de série, auditID) : rien n'est compté
// deux fois. Chaque liste est bornée par « rows » et ce qui n'est pas montré est compté.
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
/** Champs que auditd écrit en hexadécimal quand ils contiennent espaces, guillemets ou caractères de contrôle. */
const ENCODED = /^(comm|exe|name|cwd|proctitle|acct|path|ocomm|data|key|grp|old_root|root_dir|a\d+|a\d+\[\d+\])$/;
const unhex = (v: string, sep = ' ') => Buffer.from(v, 'hex').toString('utf8').replace(/\0+$/, '').replace(/\0/g, sep);
/** Paires clé=valeur d'un enregistrement (valeurs entre guillemets doubles, simples, ou nues). */
function fields(s: string): Record<string, string> {
  const out: Record<string, string> = {}, re = /([\w\[\]-]+)=("[^"]*"|'[^']*'|\S*)/g;
  for (let m; (m = re.exec(s));) {
    const k = m[1], raw = m[2];
    if (raw.startsWith('"')) out[k] = raw.slice(1, -1);
    else if (raw.startsWith("'")) { const inner = raw.slice(1, -1); out[k] = inner; Object.assign(out, Object.fromEntries(Object.entries(fields(inner)).filter(([x]) => !(x in out)))); }
    else out[k] = ENCODED.test(k) && /^([0-9A-F]{2})+$/.test(raw) && raw.length >= 2 ? unhex(raw, k === 'proctitle' ? ' ' : '␀') : raw === '(null)' ? '' : raw;
  }
  return out;
}
/** Adresse d'une structure sockaddr en hexadécimal (AF_INET, AF_INET6, AF_UNIX). */
function sockaddr(h: string): string | null {
  const b = Buffer.from(h, 'hex');
  if (b.length < 2) return null;
  const fam = b.readUInt16LE(0);
  if (fam === 2 && b.length >= 8) return `${b[4]}.${b[5]}.${b[6]}.${b[7]}:${b.readUInt16BE(2)}`;
  if (fam === 10 && b.length >= 24) { const a = Array.from({ length: 8 }, (_, i) => b.readUInt16BE(8 + 2 * i).toString(16)).join(':').replace(/(^|:)0(:0)+(:|$)/, '::'); return `[${a}]:${b.readUInt16BE(2)}`; }
  if (fam === 1) return `unix:${b.subarray(2).toString('utf8').replace(/\0[\s\S]*$/, '') || '(anonyme)'}`;
  if (fam === 16) return 'netlink';
  return `famille ${fam}`;
}
const iso = (t: number) => new Date(t * 1000).toISOString().replace('.000Z', 'Z');
const top = (m: Map<string, number>, n = 20) => Object.fromEntries([...m].sort((a, b) => b[1] - a[1]).slice(0, n));
const inc = (m: Map<string, number>, k: string, n = 1) => m.set(k, (m.get(k) ?? 0) + n);
const SENS = new Set(['ptrace', 'init_module', 'finit_module', 'delete_module', 'kexec_load', 'kexec_file_load', 'bpf', 'mount', 'umount2', 'pivot_root', 'chroot', 'setns', 'unshare', 'memfd_create', 'process_vm_writev', 'process_vm_readv', 'personality', 'keyctl', 'add_key', 'perf_event_open']);

export const isAuditd = (t: string) => /^(node=\S+ )?type=[A-Z_0-9]+ msg=audit\(\d+\.\d+:\d+\):/m.test(t);
export function auditd(text: string, rows = 50): any {
  interface Ev { t: number; serial: string; node: string; recs: { type: string; f: Record<string, string>; raw: string }[] }
  const evs = new Map<string, Ev>(), types = new Map<string, number>(), nodes = new Set<string>();
  let lines = 0, bad = 0, recs = 0, noTime = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    lines++;
    // « msg=audit(t:n): » ; les messages du démon (DAEMON_*) n'ont pas le deux-points final
    const m = line.match(/^(?:node=(\S+) )?type=([A-Z_0-9]+(?:\[\d+\])?) msg=audit\((\d+)\.(\d+):(\d+)\):? ?(.*)$/);
    if (!m) { const u = line.match(/^(?:node=\S+ )?type=([A-Z_0-9]+(?:\[\d+\])?) msg=\?/); if (u) { noTime++; inc(types, u[1]); } else bad++; continue; }
    recs++;
    const [, node = '', type, sec, ms, serial, rest] = m, raw = rest.split('\x1d')[0], f = fields(raw);
    // Format enrichi : champs interprétés en majuscules après le séparateur GS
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
  const net: any[] = [], avc: any[] = [], anom: any[] = [], conf: any[] = [], sens: any[] = [], elev: any[] = [], users = new Map<string, number>(), exes = new Map<string, number>();
  let authOk = 0, authKo = 0, sysFail = 0;
  for (const e of list) {
    const get = (t: string) => e.recs.find((r) => r.type === t)?.f, sc = get('SYSCALL'), date = iso(e.t);
    if (sc) {
      const name = sc.arch ? syscallName(sc.arch, Number(sc.syscall)) : sc._SYSCALL || `#${sc.syscall}`, who = sc._AUID || (sc.auid === UNSET ? '(aucun)' : sc.auid);
      inc(users, who); if (sc.exe) inc(exes, sc.exe);
      if (sc.key) for (const k of sc.key.split('\x01')) if (k) inc(keys, k);
      if (sc.success === 'no') { sysFail++; inc(failedBy, `${name} ← ${sc.exe ?? sc.comm ?? '?'} (${sc._EXIT || sc.exit})`); }
      if (SENS.has(name)) sens.push({ date, appel: name, exe: sc.exe, utilisateur: who, uid: sc.uid, resultat: sc.success === 'no' ? `échec ${sc._EXIT || sc.exit}` : 'réussi' });
      if (sc.auid && sc.auid !== UNSET && sc.euid === '0' && sc.auid !== '0' && sc.uid !== sc.auid) elev.push({ date, utilisateur: who, exe: sc.exe, appel: name });
      const sa = get('SOCKADDR');
      if (sa?.saddr && /^(connect|bind|sendto|sendmsg|accept|accept4)$/.test(name)) net.push({ date, appel: name, adresse: sockaddr(sa.saddr), exe: sc.exe, resultat: sc.success === 'no' ? `échec ${sc._EXIT || sc.exit}` : 'réussi' });
    }
    // Commande exécutée : EXECVE (arguments, longs arguments découpés aN[k]), avec l'appel système s'il est là
    const ex = get('EXECVE');
    if (ex) {
      const argc = Number(ex.argc ?? 0), args: string[] = [];
      for (let i = 0; i < Math.min(argc, 256); i++) { if (ex[`a${i}`] !== undefined) args.push(ex[`a${i}`]); else if (ex[`a${i}_len`] !== undefined) { let s = ''; for (let k = 0; ex[`a${i}[${k}]`] !== undefined; k++) s += ex[`a${i}[${k}]`]; args.push(s); } }
      const who = sc ? sc._AUID || (sc.auid === UNSET ? '(aucun)' : sc.auid) : undefined;
      cmds.push({ date, ...(sc ? { utilisateur: who, uid: sc.uid, euid: sc.euid, exe: sc.exe, resultat: sc.success === 'no' ? `échec ${sc._EXIT || sc.exit}` : 'réussi', ...(sc.key ? { cle: sc.key } : {}) } : {}), commande: args.join(' ') || get('PROCTITLE')?.proctitle, ...(get('CWD')?.cwd ? { repertoire: get('CWD')!.cwd } : {}) });
    }
    for (const r of e.recs) {
      if (/^USER_(LOGIN|AUTH|ERR)$/.test(r.type) || (r.type === 'USER_ACCT' && r.f.res === 'failed')) {
        const ok = r.f.res === 'success';
        ok ? authOk++ : authKo++;
        if (!ok) { inc(failAcct, r.f.acct || r.f.id || '(inconnu)'); inc(failAddr, r.f.addr && r.f.addr !== '?' ? r.f.addr : r.f.hostname || '?'); }
        auth.push({ date, type: r.type, operation: r.f.op, compte: r.f.acct || r.f.id, adresse: r.f.addr, terminal: r.f.terminal, exe: r.f.exe, resultat: ok ? 'réussi' : 'échec' });
      } else if (r.type === 'AVC') {
        const m = r.raw.match(/avc:\s+(denied|granted)\s+\{([^}]*)\}/) ?? Object.values(r.f).join(' ').match(/(denied|granted)\s+\{([^}]*)\}/);
        avc.push({ date, decision: m?.[1] === 'granted' ? 'accordé' : 'refusé', permissions: m?.[2]?.trim(), comm: r.f.comm, nom: r.f.name, source: r.f.scontext, cible: r.f.tcontext, classe: r.f.tclass });
      } else if (r.type.startsWith('ANOM_')) anom.push({ date, type: r.type, comm: r.f.comm, exe: r.f.exe, signal: r.f.sig });
      else if (r.type === 'CONFIG_CHANGE' || /^DAEMON_/.test(r.type) || r.type === 'SYSTEM_SHUTDOWN' || r.type === 'SYSTEM_BOOT') conf.push({ date, type: r.type, ...(r.f.op ? { operation: r.f.op } : {}), ...(r.f.key ? { cle: r.f.key } : {}), ...(r.f.list ? { liste: r.f.list } : {}), ...(r.f.res ? { resultat: r.f.res } : {}) });
    }
  }
  const cut = (l: any[]) => (l.length > rows ? { premiers: l.slice(0, rows), non_montres: l.length - rows } : l);
  return {
    format: 'Journal d’audit Linux (auditd)', lignes: lines, enregistrements: recs, evenements: list.length, ...(noTime ? { enregistrements_sans_horodatage: noTime } : {}), ...(bad ? { lignes_illisibles: bad } : {}),
    ...(list.length ? { periode: { debut: iso(list[0].t), fin: iso(list[list.length - 1].t) } } : {}), ...(nodes.size ? { machines: [...nodes] } : {}),
    architectures: [...new Set(list.flatMap((e) => e.recs.filter((r) => r.type === 'SYSCALL' && r.f.arch).map((r) => ARCH_NAME[r.f.arch.toLowerCase()] ?? r.f.arch)))],
    types: top(types, 100), utilisateurs: top(users), executables: top(exes),
    commandes: cut(cmds), authentifications: { reussies: authOk, echouees: authKo, echecs_par_compte: top(failAcct), echecs_par_adresse: top(failAddr), detail: cut(auth) },
    appels_echoues: { total: sysFail, par_appel: top(failedBy, 30) }, ...(keys.size ? { cles_de_regles: top(keys, 50) } : {}),
    ...(net.length ? { reseau: cut(net) } : {}), ...(sens.length ? { appels_sensibles: cut(sens) } : {}), ...(elev.length ? { elevations: cut(elev) } : {}),
    ...(avc.length ? { selinux: cut(avc) } : {}), ...(anom.length ? { anomalies_noyau: cut(anom) } : {}), ...(conf.length ? { configuration: cut(conf) } : {}),
  };
}

// ---------- Kubernetes ----------
const K8S_HEAD = /"apiVersion"\s*:\s*"audit\.k8s\.io\/|"@type"\s*:\s*"type\.googleapis\.com\/google\.cloud\.audit\.AuditLog"[\s\S]{0,4000}"serviceName"\s*:\s*"k8s\.io"|"category"\s*:\s*"kube-audit(-admin)?"/;
export const isK8sAudit = (t: string) => K8S_HEAD.test(t.slice(0, 8000));
const STAGE: Record<string, number> = { ResponseComplete: 4, Panic: 3, ResponseStarted: 2, RequestReceived: 1 };
/** Code gRPC des journaux GKE → code HTTP équivalent (0 OK, 7 refus, 16 non authentifié, 5 introuvable…). */
const GRPC: Record<number, number> = { 0: 200, 3: 400, 5: 404, 6: 409, 7: 403, 9: 400, 13: 500, 14: 503, 16: 401 };
/** Événement d'audit natif, ou enveloppé : AKS (properties.log), GKE (protoPayload AuditLog), CloudWatch (message). */
function k8sEvent(j: any): { e: any; source: string } | null {
  if (j?.kind === 'Event' && /^audit\.k8s\.io\//.test(j.apiVersion ?? '')) return { e: j, source: 'natif' };
  const inner = j?.properties?.log ?? j?.message ?? j?.log ?? j?.['@message'];
  if (inner) { let x = inner; if (typeof x === 'string') { try { x = JSON.parse(x); } catch { x = null; } } if (x?.kind === 'Event') return { e: x, source: j?.properties ? 'AKS' : 'enveloppé' }; }
  const p = j?.protoPayload;
  if (p?.['@type'] === 'type.googleapis.com/google.cloud.audit.AuditLog' && p.serviceName === 'k8s.io') {
    const m = String(p.methodName ?? ''), verb = m.split('.').pop(), code = p.status?.code !== undefined ? GRPC[p.status.code] ?? 500 : 200;
    return { e: { auditID: j.insertId ?? j.operation?.id, stage: 'ResponseComplete', verb, requestURI: p.resourceName, user: { username: p.authenticationInfo?.principalEmail }, sourceIPs: p.requestMetadata?.callerIp ? [p.requestMetadata.callerIp] : [], userAgent: p.requestMetadata?.callerSuppliedUserAgent, objectRef: { resource: m.match(/^io\.k8s\.(?:[\w-]+\.)*?v\d\w*\.([\w-]+)\.\w+$/)?.[1] ?? p.resourceName }, responseStatus: { code, message: p.status?.message }, stageTimestamp: j.timestamp ?? j.receiveTimestamp, annotations: p.authorizationInfo?.some((a: any) => a.granted === false) ? { 'authorization.k8s.io/decision': 'forbid' } : {} }, source: 'GKE' };
  }
  return null;
}
/** Objet visé déduit de l'URI quand l'événement n'a pas d'objectRef : /api/v1[/namespaces/ns]/ressource[/nom[/sous]]
 *  ou /apis/groupe/version/… ; les URI hors API (/healthz, /metrics…) n'en ont pas. */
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
  // Une requête : même auditID, même verbe, même URI ; l'étape la plus avancée est gardée (RequestReceived et
  // ResponseComplete ne comptent qu'une fois)
  const by = new Map<string, any>();
  let noId = 0;
  for (const e of raw) { const id = e.auditID ? `${e.auditID}|${e.verb}|${e.requestURI}` : `sans-id-${noId++}`, p = by.get(id); if (!p || (STAGE[e.stage] ?? 0) > (STAGE[p.stage] ?? 0)) by.set(id, e); }
  const evs = [...by.values()].sort((a, b) => String(a.stageTimestamp ?? a.requestReceivedTimestamp).localeCompare(String(b.stageTimestamp ?? b.requestReceivedTimestamp)));
  const verbs = new Map<string, number>(), res = new Map<string, number>(), users = new Map<string, number>(), ips = new Map<string, number>(), agents = new Map<string, number>(), levels = new Map<string, number>(), codes = new Map<string, number>();
  const denied: any[] = [], execs: any[] = [], secrets: any[] = [], anon: any[] = [], priv: any[] = [], rbac: any[] = [];
  const objName = (o: any) => (o ? `${o.namespace ? `${o.namespace}/` : ''}${o.resource ?? ''}${o.subresource ? `/${o.subresource}` : ''}${o.name ? ` ${o.name}` : ''}` : '');
  for (const e of evs) {
    const u = e.user?.username ?? '(inconnu)', o = e.objectRef ?? uriRef(e.requestURI), code = e.responseStatus?.code, date = e.stageTimestamp ?? e.requestReceivedTimestamp;
    inc(verbs, e.verb ?? '?'); inc(res, o?.resource ? `${o.apiGroup ? `${o.apiGroup}/` : ''}${o.resource}${o.subresource ? `/${o.subresource}` : ''}` : e.requestURI?.split('?')[0] ?? '?'); inc(users, u); if (e.level) inc(levels, e.level);
    for (const ip of e.sourceIPs ?? []) inc(ips, ip);
    if (e.userAgent) inc(agents, e.userAgent.split(' ')[0]);
    if (code) inc(codes, String(code));
    const decision = e.annotations?.['authorization.k8s.io/decision'];
    if (code === 401 || code === 403 || decision === 'forbid') denied.push({ date, utilisateur: u, verbe: e.verb, objet: objName(o) || e.requestURI, code, raison: e.annotations?.['authorization.k8s.io/reason'] || e.responseStatus?.message || e.responseStatus?.reason });
    if (o?.resource === 'pods' && /^(exec|attach|portforward)$/.test(o.subresource ?? '')) { const q = new URLSearchParams((e.requestURI ?? '').split('?')[1] ?? ''); execs.push({ date, utilisateur: u, pod: `${o.namespace}/${o.name}`, action: o.subresource, ...(q.getAll('command').length ? { commande: q.getAll('command').join(' ') } : {}), ...(q.get('container') ? { conteneur: q.get('container') } : {}), code }); }
    if (o?.resource === 'secrets' && e.verb !== 'watch') secrets.push({ date, utilisateur: u, verbe: e.verb, secret: objName(o), code });
    if (u === 'system:anonymous' || (e.user?.groups ?? []).includes('system:unauthenticated')) anon.push({ date, verbe: e.verb, uri: e.requestURI, code, adresses: e.sourceIPs });
    if (/^(clusterrolebindings|rolebindings|clusterroles|roles)$/.test(o?.resource ?? '') && /^(create|update|patch|delete)$/.test(e.verb)) rbac.push({ date, utilisateur: u, verbe: e.verb, objet: objName(o), code });
    const spec = e.requestObject?.spec;
    if (o?.resource === 'pods' && e.verb === 'create' && spec) {
      const why = [spec.hostPID && 'hostPID', spec.hostNetwork && 'hostNetwork', spec.hostIPC && 'hostIPC', ...(spec.containers ?? []).flatMap((c: any) => [c.securityContext?.privileged && `${c.name} privilégié`, c.securityContext?.allowPrivilegeEscalation && `${c.name} escalade permise`, ...(c.securityContext?.capabilities?.add ?? []).map((x: string) => `${c.name} +${x}`)]), ...(spec.volumes ?? []).filter((v: any) => v.hostPath).map((v: any) => `hostPath ${v.hostPath.path}`)].filter(Boolean);
      if (why.length) priv.push({ date, utilisateur: u, pod: objName(o), raisons: why, code });
    }
  }
  const cut = (l: any[]) => (l.length > rows ? { premiers: l.slice(0, rows), non_montres: l.length - rows } : l);
  const first = evs[0], last = evs[evs.length - 1];
  return {
    format: 'Journal d’audit Kubernetes', enregistrements: raw.length, requetes: evs.length, ...(raw.length > evs.length ? { etapes_regroupees: raw.length - evs.length } : {}), sources: top(sources), ...(foreign ? { objets_hors_audit: foreign } : {}), ...(bad ? { lignes_illisibles: bad } : {}),
    ...(evs.length ? { periode: { debut: first.stageTimestamp ?? first.requestReceivedTimestamp, fin: last.stageTimestamp ?? last.requestReceivedTimestamp } } : {}),
    niveaux: top(levels), verbes: top(verbs, 30), ressources: top(res, 40), utilisateurs: top(users, 30), adresses: top(ips, 30), clients: top(agents, 20), codes: top(codes, 30),
    refus: cut(denied), executions_dans_les_pods: cut(execs), acces_aux_secrets: cut(secrets), acces_anonymes: cut(anon), pods_privilegies: cut(priv), changements_rbac: cut(rbac),
  };
}
