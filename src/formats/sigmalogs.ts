// Journaux lus par le moteur Sigma (sigma.ts) : EVTX ; événements Windows en XML (rendu de Splunk, wevtutil /f:xml,
// Get-WinEvent ToXml) ou en JSON (evtx_dump, python-evtx, Velociraptor, Winlogbeat, NXLog, tables à plat) ; Sysmon pour
// Linux dans syslog ; auditd ; audit Kubernetes ; journaux nuage en JSON (AWS CloudTrail, Google Cloud, Azure, Okta,
// Microsoft 365, GitHub, Bitbucket) ; Zeek (JSON et TSV) ; OpenCanary ; serveurs web (Apache, Nginx, IIS et W3C) ;
// proxys (Squid, W3C) ; clé=valeur (FortiGate…) ; texte ligne à ligne. gzip décompressé, UTF-16 converti. Lu depuis le
// tampon, ligne à ligne ou objet par objet : pas de chaîne géante. Rien n'est écarté en silence : lignes, objets ou
// enregistrements non lus sont comptés par raison, et les formes d'événements rencontrées aussi.
import { gunzipSync } from 'node:zlib';
import { parseEvtx, evtxStats, evtxGaps } from './windows.ts';
import { newFields, addField, addAlias, fieldKey, type Fields, type SigmaEvent, type LogKind } from './sigma.ts';

export interface SigmaLog {
  log: LogKind; format: string; events: Iterable<SigmaEvent>;
  /** Taille lue (octets, après décompression et conversion en UTF-8) et position atteinte par la lecture des événements
   *  (progression). */
  size: number; at: { pos: number };
  /** Lignes, objets ou enregistrements non lus, par raison (rempli pendant la lecture des événements). */
  skipped: Record<string, number>;
  /** Formes d'événements rencontrées (rempli pendant la lecture des événements). */
  shapes: Record<string, number>;
  notes: string[];
}
const isMap = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const bump = (o: Record<string, number>, k: string, n = 1) => { o[k] = (o[k] ?? 0) + n; };
/** Taille décompressée au plus d'un journal gzip (au-delà : erreur dite, jamais de coupe silencieuse). */
const GZ_MAX = 2 ** 31;
/** Date ISO depuis une chaîne ou un nombre (secondes, ou millisecondes depuis 1970). */
function iso(v: unknown): string | undefined {
  if (typeof v === 'string') return v || undefined;
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) { const d = new Date(v > 1e12 ? v : v * 1000); return Number.isNaN(+d) ? undefined : d.toISOString(); }
  return undefined;
}

// ───── XML d'événement Windows (EVTX, rendu XML de Splunk, wevtutil, Sysmon pour Linux) ─────
const xmlUnescape = (s: string) => s.replace(/&(lt|gt|amp|quot|apos|#x[0-9a-f]+|#\d+);/gi, (_, e: string) => (e[0] === '#' ? String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : Number(e.slice(1))) : ({ lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" } as Record<string, string>)[e.toLowerCase()]));
/** Champs d'un événement Windows en XML : System (EventID, Provider_Name, Channel…), EventData (Data Name=…), UserData.
 *  Attributs entre guillemets ou apostrophes (rendu de Splunk, Sysmon pour Linux). */
export function evtxFields(xml: string): Fields {
  const f = newFields(), add = (k: string, v: string) => addField(f, k, v);
  const sys = xml.match(/<System>([\s\S]*?)<\/System>/)?.[1] ?? '';
  const tag = (t: string) => sys.match(new RegExp(`<${t}(?:\\s[^>]*)?>([^<]*)</${t}>`))?.[1];
  for (const t of ['EventID', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'EventRecordID', 'Channel', 'Computer']) { const v = tag(t); if (v !== undefined) add(t, xmlUnescape(v)); }
  const attr = (el: string, a: string) => sys.match(new RegExp(`<${el}\\b[^>]*?\\s${a}=(["'])(.*?)\\1`, 'i'))?.[2];
  const prov = attr('Provider', 'Name'); if (prov !== undefined) add('Provider_Name', xmlUnescape(prov));
  const guid = attr('Provider', 'Guid'); if (guid !== undefined) add('Provider_Guid', guid);
  const time = attr('TimeCreated', 'SystemTime'); if (time !== undefined) add('TimeCreated', time);
  const pid = attr('Execution', 'ProcessID'); if (pid !== undefined) add('ExecutionProcessID', pid);
  const sid = attr('Security', 'UserID'); if (sid !== undefined) add('SecurityUserID', sid);
  for (const m of xml.matchAll(/<Data Name=(["'])(.*?)\1\s*(?:\/>|>([\s\S]*?)<\/Data>)/g)) add(xmlUnescape(m[2]), xmlUnescape(m[3] ?? ''));
  const anon = [...(xml.match(/<EventData>([\s\S]*?)<\/EventData>/)?.[1] ?? '').matchAll(/<Data>([\s\S]*?)<\/Data>/g)].map((m) => xmlUnescape(m[1]));
  anon.forEach((v, k) => add(`Data${k + 1}`, v));
  for (const m of (xml.match(/<UserData>([\s\S]*?)<\/UserData>/)?.[1] ?? '').matchAll(/<([A-Za-z_][\w.-]*)(?:\s[^>]*)?>([^<]*)<\/\1>/g)) add(m[1], xmlUnescape(m[2]));
  return f;
}
const OPEN = Buffer.from('<Event'), CLOSE = Buffer.from('</Event>');
const nl = (b: Buffer, s: number, e: number) => { let n = 0; for (let i = b.indexOf(10, s); i >= 0 && i < e; i = b.indexOf(10, i + 1)) n++; return n; };
/** Blocs « <Event …>…</Event> » d'un texte ; le texte entre les blocs (hors déclaration XML et « <Events> ») est compté. */
function* xmlBlocks(b: Buffer, sk: Record<string, number>, at: { pos: number }): Generator<{ xml: string; line: number }> {
  let i = 0, line = 1, junk = 0, ex = '';
  for (;;) {
    let s = b.indexOf(OPEN, i);
    while (s >= 0 && ![0x20, 0x3e, 0x0a, 0x0d, 0x09].includes(b[s + 6])) s = b.indexOf(OPEN, s + 6);
    const gapEnd = s < 0 ? b.length : s;
    // Texte entre deux blocs, ligne à ligne (sans le convertir d'un seul tenant)
    for (let p = i; p < gapEnd;) {
      let q = b.indexOf(10, p);
      if (q < 0 || q > gapEnd) q = gapEnd;
      const l = b.toString('utf8', p, Math.min(q, p + 4096)).replace(/<\?xml[^>]*\?>|<\/?Events>/g, '').trim();
      if (l) { junk++; ex ||= l.slice(0, 60); }
      if (q < gapEnd) line++;
      p = q + 1;
    }
    if (s < 0) break;
    const e = b.indexOf(CLOSE, s);
    if (e < 0) { bump(sk, 'événement XML sans balise de fin « </Event> »'); break; }
    const end = e + CLOSE.length;
    at.pos = end;
    yield { xml: b.toString('utf8', s, end), line };
    line += nl(b, s, end);
    i = end;
  }
  if (junk) bump(sk, `lignes de texte hors événements XML (par exemple « ${ex} »)`, junk);
}

// ───── Lignes ─────
/** Lignes d'un tampon UTF-8, sans le convertir en une seule chaîne ; « at.pos » suit la lecture. */
function* lines(b: Buffer, at: { pos: number }): Generator<{ s: string; n: number }> {
  let i = 0, n = 0;
  while (i < b.length) { let e = b.indexOf(10, i); if (e < 0) e = b.length; n++; let s = b.toString('utf8', i, e); if (s.endsWith('\r')) s = s.slice(0, -1); at.pos = e + 1; yield { s, n }; i = e + 1; }
}
const leadTime = (s: string) => s.match(/^\S*?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/)?.[1];
// Produit d'une ligne de texte : message Cisco (« %FACILITE-n-MNEMONIQUE: »), ou syslog (RFC 3164 ou 5424) dont le
// programme donne le service Sigma (sshd, sudo, cron, vsftpd, clamav, guacamole, auth, sinon syslog)
const CISCO = /%[A-Z][A-Z0-9_]*-\d-[A-Z0-9_]+:/;
const RFC3164 = /^(?:<\d{1,3}>)?(?:[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}(?:\.\d+)?|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) \S+ \(?([A-Za-z_][\w.\/-]*?)\)?(?:\[\d+\])?: /;
const RFC5424 = /^<\d{1,3}>1 \S+ \S+ (\S+) \S+ \S+ /;
const PROG_SERVICE: [RegExp, string][] = [[/^sshd$/, 'sshd'], [/^sudo$/, 'sudo'], [/^(cron|crond|anacron)$/i, 'cron'], [/^vsftpd$/, 'vsftpd'], [/^(clamd|freshclam|clamonacc|clamav.*)$/, 'clamav'], [/^(guacd|guacamole.*)$/, 'guacamole'], [/^(su|login|passwd|useradd|userdel|usermod|groupadd|groupdel|chpasswd|chage|gpasswd|systemd-logind|unix_chkpwd|polkitd|pkexec)$/, 'auth']];
function lineProduct(s: string): { product?: string; service?: string; shape: string } {
  if (CISCO.test(s)) return { product: 'cisco', shape: 'ligne Cisco (IOS, NX-OS, ASA)' };
  const m = s.match(RFC3164) ?? s.match(RFC5424);
  if (m) { const svc = PROG_SERVICE.find(([re]) => re.test(m[1]))?.[1] ?? 'syslog'; return { product: 'linux', service: svc, shape: `ligne syslog (Linux ou Unix), service ${svc}` }; }
  return { shape: 'ligne de texte (produit non reconnu)' };
}

// ───── auditd ─────
const AUDITD = /(?:^|\s)type=\S+ msg=audit\(/;
/** Enregistrement auditd : « type=… msg=audit(…): clé=valeur… » (préfixe syslog ou « node= » admis), valeurs hexadécimales
 *  décodées, « msg='…' » déplié. */
export function auditdFields(line: string): Fields | null {
  const at = line.search(AUDITD);
  if (at < 0) return null;
  const f = newFields(), add = (k: string, v: string) => addField(f, k, v);
  const node = line.slice(0, at + 1).match(/(?:^|\s)node=(\S+)/)?.[1];
  if (node) add('node', node);
  const pairs = (s: string) => {
    for (const m of s.matchAll(/([A-Za-z0-9_-]+)=("([^"]*)"|'([^']*)'|(\S+))/g)) {
      const k = m[1];
      if (m[4] !== undefined && k === 'msg') { pairs(m[4]); continue; }
      let v = m[3] ?? m[4] ?? m[5] ?? '';
      // Arguments et titres de processus écrits en hexadécimal (caractères spéciaux) : décodés, NUL → espace
      if (m[5] !== undefined && /^(a\d+|proctitle|cmd|comm|exe|name|cwd|data)$/.test(k) && /^([0-9A-F]{2})+$/.test(v)) { const t = Buffer.from(v, 'hex').toString('utf8'); if (/^[\x20-\x7e\x00\t\n -￿]*$/.test(t)) v = t.replace(/\0/g, ' ').trim(); }
      add(k, v);
    }
  };
  pairs(line.slice(at).replace(/ msg=audit\([^)]*\):/, ''));
  return f;
}

// ───── JSON ─────
/** Objet JSON aplati en champs pointés (« objectRef.resource ») ; les tableaux donnent plusieurs valeurs. Rend vrai si
 *  une partie trop imbriquée (plus de 64 niveaux) n'a pas été lue. */
function flatten(o: unknown, cb: (path: string, v: string) => void, path = '', depth = 0): boolean {
  if (depth > 64) return true;
  if (o === null || o === undefined) { if (path) cb(path, ''); return false; }
  let deep = false;
  if (Array.isArray(o)) { for (const x of o) deep = flatten(x, cb, path, depth + 1) || deep; return deep; }
  // « {} » des noms de champs multivalués de Splunk (« authorizationInfo{}.permission ») retiré
  if (typeof o === 'object') { for (const [k, x] of Object.entries(o)) { const kk = k.includes('{}') ? k.replace(/\{\}/g, '') : k; deep = flatten(x, cb, path ? `${path}.${kk}` : kk, depth + 1) || deep; } return deep; }
  cb(path, String(o));
  return false;
}
const DEEP = 'objets JSON imbriqués sur plus de 64 niveaux (parties profondes non lues)';
export function jsonFields(o: unknown, sk?: Record<string, number>): Fields {
  const f = newFields();
  if (flatten(o, (p, v) => addField(f, p, v)) && sk) bump(sk, DEEP);
  return f;
}
const TEXT_KEYS = ['#text', 'Value', 'value', '#value', '$', '_'];
/** Valeurs texte d'un nœud JSON issu de XML (« #text », « Value »…). */
function vals(v: unknown): string[] {
  if (v === null || v === undefined) return [''];
  if (Array.isArray(v)) return v.flatMap(vals);
  if (isMap(v)) { for (const k of TEXT_KEYS) if (k in v) return vals(v[k]); return []; }
  return [String(v)];
}
/** Attributs d'un nœud JSON issu de XML (« #attributes », « @Nom », « Nom_attributes » voisin). */
function attrsOf(...vs: unknown[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const v of vs) if (isMap(v)) for (const [k, x] of [...Object.entries(v), ...Object.entries(isMap(v['#attributes']) ? v['#attributes'] : {})]) if (k !== '#attributes' && k !== '#text') out[k.replace(/^@/, '')] = x;
  return out;
}
function systemFields(sys: Record<string, any>, add: (k: string, v: string) => void): string | undefined {
  for (const t of ['EventID', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'EventRecordID', 'Channel', 'Computer']) if (sys[t] !== undefined && sys[t] !== null) for (const s of vals(sys[t])) add(t, s);
  const prov = attrsOf(sys.Provider, sys.Provider_attributes);
  if (prov.Name !== undefined) add('Provider_Name', String(prov.Name));
  if (prov.Guid !== undefined) add('Provider_Guid', String(prov.Guid));
  const time = iso(attrsOf(sys.TimeCreated, sys.TimeCreated_attributes).SystemTime);
  if (time) add('TimeCreated', time);
  const ex = attrsOf(sys.Execution, sys.Execution_attributes);
  if (ex.ProcessID !== undefined) add('ExecutionProcessID', String(ex.ProcessID));
  const se = attrsOf(sys.Security, sys.Security_attributes), uid = se.UserID ?? se.UserId;
  if (uid !== undefined) add('SecurityUserID', String(uid));
  return time;
}
/** EventData : champs nommés, « Data » anonymes (Data1, Data2…) ou nommés par attribut, ou XML en texte (table Event d'Azure). */
function dataFields(d: unknown, add: (k: string, v: string) => void): void {
  if (typeof d === 'string') { for (const m of d.matchAll(/<Data Name=(["'])(.*?)\1\s*(?:\/>|>([\s\S]*?)<\/Data>)/g)) add(xmlUnescape(m[2]), xmlUnescape(m[3] ?? '')); return; }
  if (!isMap(d)) return;
  let n = 0;
  for (const [k, v] of Object.entries(d)) {
    if (k === '#attributes' || k.endsWith('_attributes') || k.startsWith('@')) continue;
    if (k !== 'Data') { for (const s of vals(v)) add(k, s); continue; }
    for (const it of Array.isArray(v) ? v : [v]) {
      if (!isMap(it)) { for (const s of vals(it)) add(`Data${++n}`, s); continue; }
      const name = attrsOf(it).Name, texts = vals(it);
      if (name !== undefined) add(String(name), texts.join(''));
      else for (const s of texts) add(`Data${++n}`, s);
    }
  }
}
/** UserData et autres arbres : chaque feuille sous son propre nom (comme l'XML). */
function leafFields(v: unknown, add: (k: string, v: string) => void, key?: string, depth = 0): void {
  if (depth > 32 || v === undefined) return;
  if (Array.isArray(v)) { for (const x of v) leafFields(x, add, key, depth + 1); return; }
  if (isMap(v)) {
    if (key && TEXT_KEYS.some((k) => k in v)) { for (const s of vals(v)) add(key, s); return; }
    for (const [k, x] of Object.entries(v)) if (k !== '#attributes' && !k.startsWith('@') && !k.endsWith('_attributes')) leafFields(x, add, k, depth + 1);
    return;
  }
  if (key !== undefined) add(key, v === null ? '' : String(v));
}
type WinShape = 'xml' | 'evtx_dump' | 'system' | 'winlogbeat' | 'winlogbeat6' | 'flat';
const WIN_SHAPE_NAMES: Record<WinShape, string> = { xml: 'Windows XML (champ « _raw » d’un export Splunk)', evtx_dump: 'Windows « Event.System / EventData » (evtx_dump, python-evtx, Chainsaw)', system: 'Windows « System / EventData » (Velociraptor…)', winlogbeat: 'Windows Winlogbeat (« winlog »)', winlogbeat6: 'Windows Winlogbeat 5-6 (« event_data »)', flat: 'Windows à plat (EventID + canal : NXLog, tables Sentinel…)' };
const lowerKeys = (o: Record<string, any>) => new Map(Object.keys(o).map((k) => [k.toLowerCase(), k]));
function winShape(o: unknown): WinShape | null {
  if (!isMap(o)) return null;
  if (typeof o.__xml === 'string') return 'xml';
  if (isMap(o.Event) && isMap(o.Event.System)) return 'evtx_dump';
  if (isMap(o.System) && (o.System.EventID !== undefined || o.System.Channel !== undefined)) return 'system';
  if (isMap(o.winlog) && (o.winlog.event_id !== undefined || o.winlog.channel !== undefined)) return 'winlogbeat';
  if (o.event_id !== undefined && (o.log_name !== undefined || o.source_name !== undefined)) return 'winlogbeat6';
  const k = lowerKeys(o);
  return (k.has('eventid') || k.has('eventcode')) && (k.has('channel') || k.has('eventlog') || k.has('logname')) ? 'flat' : null;
}
/** Événement Windows écrit en JSON → mêmes champs que l'EVTX (EventID, Channel, Provider_Name, données nommées) ; les
 *  chemins JSON d'origine restent lisibles (alias cachés), pour les règles et les pipelines qui les nomment. */
export function winJsonFields(o: unknown, sk?: Record<string, number>): { fields: Fields; time?: string; shape: string } | null {
  const shape = winShape(o);
  if (!shape || !isMap(o)) return null;
  if (shape === 'xml') { const f = evtxFields(o.__xml), time = f.get('timecreated')?.[0]; return { fields: f, ...(time ? { time } : {}), shape: WIN_SHAPE_NAMES.xml }; }
  const f = newFields(), add = (k: string, v: string) => addField(f, k, v);
  let time: string | undefined, consumed: (p: string) => boolean;
  if (shape === 'evtx_dump' || shape === 'system') {
    const ev = shape === 'evtx_dump' ? o.Event : o;
    time = systemFields(ev.System, add); dataFields(ev.EventData, add); leafFields(ev.UserData, add);
    consumed = shape === 'evtx_dump' ? (p) => p === 'Event' || p.startsWith('Event.') : (p) => /^(System|EventData|UserData)(\.|$)/.test(p);
  } else if (shape === 'winlogbeat' || shape === 'winlogbeat6') {
    const w = shape === 'winlogbeat' ? o.winlog : o, pre = shape === 'winlogbeat' ? 'winlog.' : '';
    const map: Record<string, string> = shape === 'winlogbeat' ? { event_id: 'EventID', channel: 'Channel', provider_name: 'Provider_Name', provider_guid: 'Provider_Guid', computer_name: 'Computer', record_id: 'EventRecordID', version: 'Version' } : { event_id: 'EventID', log_name: 'Channel', source_name: 'Provider_Name', computer_name: 'Computer', record_number: 'EventRecordID' };
    for (const [k, n] of Object.entries(map)) if (w[k] !== undefined && w[k] !== null) for (const s of vals(w[k])) add(n, s);
    if (shape === 'winlogbeat' && w.process?.pid !== undefined) add('ExecutionProcessID', String(w.process.pid));
    if (shape === 'winlogbeat' && w.user?.identifier !== undefined) add('SecurityUserID', String(w.user.identifier));
    dataFields(w.event_data, add); leafFields(w.user_data, add);
    time = iso(o['@timestamp']);
    const used = new Set([...Object.keys(map), ...(shape === 'winlogbeat' ? ['process.pid', 'user.identifier'] : [])].map((k) => pre + k));
    consumed = (p) => used.has(p) || p.startsWith(`${pre}event_data.`) || p.startsWith(`${pre}user_data.`) || p === `${pre}event_data` || p === `${pre}user_data`;
  } else {
    // À plat : EventID et canal au premier niveau, données nommées à côté
    const k = lowerKeys(o), pick = (...n: string[]) => n.map((x) => k.get(x)).find((x) => x !== undefined);
    const id = pick('eventid', 'eventcode')!, ch = pick('channel', 'eventlog', 'logname')!, prov = pick('provider_name', 'providername', 'sourcename', 'provider', 'source'), host = pick('computer', 'hostname', 'computername');
    for (const s of vals(o[id])) add('EventID', s);
    for (const s of vals(o[ch])) add('Channel', s);
    if (prov && !isMap(o[prov])) for (const s of vals(o[prov])) add('Provider_Name', s);
    if (host) for (const s of vals(o[host])) add('Computer', s);
    const data = pick('eventdata');
    if (data && typeof o[data] === 'string') dataFields(o[data], add);
    time = iso(o[pick('eventtime', 'timegenerated', 'timecreated', '@timestamp', 'timestamp') ?? '']);
    const used = new Set([id, ch, prov, host, data].filter((x): x is string => !!x));
    consumed = (p) => used.has(p);
  }
  // Chemins d'origine : affichés s'ils ne sont pas déjà rendus sous un nom Windows, cachés (mais lisibles) sinon
  if (flatten(o, (p, v) => (consumed(p) ? addAlias(f, p, v) : addField(f, p, v))) && sk) bump(sk, DEEP);
  return { fields: f, time, shape: WIN_SHAPE_NAMES[shape] };
}
interface Product { product: string; service?: string; name: string; ocsf?: boolean }
const AZURE_SERVICE: Record<string, string> = { signinlogs: 'signinlogs', noninteractiveusersigninlogs: 'signinlogs', aadnoninteractiveusersigninlogs: 'signinlogs', serviceprincipalsigninlogs: 'signinlogs', aadserviceprincipalsigninlogs: 'signinlogs', managedidentitysigninlogs: 'signinlogs', aadmanagedidentitysigninlogs: 'signinlogs', auditlogs: 'auditlogs', administrative: 'activitylogs', azureactivity: 'activitylogs', riskyusers: 'riskdetection', userriskevents: 'riskdetection', aaduserriskevents: 'riskdetection', aadriskyusers: 'riskdetection' };
const scalarOf = (v: unknown) => (isMap(v) ? v.value : v);
/** Service Zeek d'un objet sans « _path », déduit de ses champs caractéristiques (conn, dns, http, dce_rpc…). */
function zeekService(o: Record<string, any>): string | undefined {
  if (typeof o._path === 'string') return o._path;
  const has = (k: string) => o[k] !== undefined;
  if (has('query') && (has('qtype') || has('qtype_name') || has('rcode') || has('trans_id'))) return 'dns';
  if (has('method') && has('uri')) return 'http';
  if (has('endpoint') && has('operation')) return 'dce_rpc';
  if (has('cookie') || (has('security_protocol') && has('result'))) return 'rdp';
  if (has('request_type') && has('client')) return 'kerberos';
  if (has('fuid') && has('action') && has('path')) return 'smb_files';
  if (has('conn_state') || (has('proto') && has('duration'))) return 'conn';
  if (has('server_name') && (has('cipher') || has('version'))) return 'ssl';
  if (has('certificate.serial') || isMap(o.certificate)) return 'x509';
  return undefined;
}
/** Produit d'un objet JSON (taxonomie Sigma), reconnu à des champs caractéristiques ; null si rien de sûr. */
function jsonProduct(o: Record<string, any>): Product | null {
  if (typeof o.apiVersion === 'string' && /^audit\.k8s\.io\//.test(o.apiVersion)) return { product: 'kubernetes', service: 'audit', name: 'audit Kubernetes' };
  if (typeof o.eventSource === 'string' && o.eventName !== undefined && (o.awsRegion !== undefined || o.eventVersion !== undefined || isMap(o.userIdentity))) return { product: 'aws', service: 'cloudtrail', name: 'AWS CloudTrail' };
  if (isMap(o.metadata) && /cloudtrail/i.test(String(o.metadata.product?.name ?? '')) && isMap(o.api)) return { product: 'aws', service: 'cloudtrail', name: 'AWS CloudTrail au schéma OCSF (Amazon Security Lake)', ocsf: true };
  if ((isMap(o.protoPayload) && /AuditLog/.test(String(o.protoPayload['@type'] ?? ''))) || (typeof o.logName === 'string' && /cloudaudit\.googleapis\.com/.test(o.logName)) || Object.keys(o).some((k) => k.startsWith('data.protoPayload.') || k.startsWith('protoPayload.'))) {
    // Objet natif ou export à plat (Splunk : « data.protoPayload.serviceName ») ; Workspace transmis à Cloud Logging
    const s = String(o.protoPayload?.serviceName ?? o['protoPayload.serviceName'] ?? o['data.protoPayload.serviceName'] ?? '');
    return { product: 'gcp', service: /login\.googleapis/.test(s) ? 'google_workspace.login' : /admin\.googleapis/.test(s) ? 'google_workspace.admin' : 'gcp.audit', name: 'Google Cloud (journal d’audit)' };
  }
  if (isMap(o.gcp) && isMap(o.gcp.audit)) return { product: 'gcp', service: 'gcp.audit', name: 'Google Cloud (journal d’audit, format Filebeat / Elastic)' };
  if (typeof o.kind === 'string' && o.kind.startsWith('admin#reports#activity')) return { product: 'gcp', service: `google_workspace.${String(o.id?.applicationName ?? 'admin')}`, name: 'Google Workspace (rapports d’activité)' };
  if (o.eventType !== undefined && isMap(o.actor) && o.published !== undefined && (o.displayMessage !== undefined || o.outcome !== undefined)) return { product: 'okta', service: 'okta', name: 'Okta (System Log)' };
  if (o.Workload !== undefined && o.Operation !== undefined && (o.RecordType !== undefined || o.CreationTime !== undefined)) return { product: 'm365', name: 'Microsoft 365 (journal d’audit unifié)' };
  if (o.operationName !== undefined && (o.resourceId !== undefined || o.tenantId !== undefined || o.subscriptionId !== undefined) && (o.time !== undefined || o.eventTimestamp !== undefined || o.category !== undefined || o.caller !== undefined)) { const s = AZURE_SERVICE[String(scalarOf(o.category) ?? '').toLowerCase()]; return { product: 'azure', ...(s ? { service: s } : {}), name: 'Azure (journaux d’activité, de connexion ou d’audit)' }; }
  if (typeof o.Type === 'string' && AZURE_SERVICE[o.Type.toLowerCase()] && o.TenantId !== undefined) return { product: 'azure', service: AZURE_SERVICE[o.Type.toLowerCase()], name: 'Azure (table Log Analytics)' };
  if (isMap(o.auditType) && o.auditType.action !== undefined) return { product: 'bitbucket', service: 'audit', name: 'Bitbucket (audit)' };
  if (o.action !== undefined && (o.actor !== undefined || o.actor_id !== undefined) && (o.org !== undefined || o.repo !== undefined || o.business !== undefined || o.user !== undefined) && (o['@timestamp'] !== undefined || o.created_at !== undefined)) return { product: 'github', service: 'audit', name: 'GitHub (journal d’audit)' };
  if (o.logtype !== undefined && o.dst_host !== undefined && (o.local_time !== undefined || o.utc_time !== undefined)) return { product: 'opencanary', name: 'OpenCanary' };
  if ((typeof o._path === 'string' && o.ts !== undefined) || (o.uid !== undefined && o.ts !== undefined && (o['id.orig_h'] !== undefined || isMap(o.id)))) { const s = zeekService(o); return { product: 'zeek', ...(s ? { service: s } : {}), name: `Zeek ${s ?? '(type de journal non reconnu)'}` }; }
  return null;
}
/** Champs d'audit GCP nommés par Filebeat / Elastic (« gcp.audit.x ») ↔ noms natifs sous « protoPayload » (clés de
 *  correspondance, sans casse). */
const GCP_FILEBEAT: Record<string, string> = { methodname: 'method_name', servicename: 'service_name', resourcename: 'resource_name', 'authenticationinfo.principalemail': 'authentication_info.principal_email', 'authorizationinfo.permission': 'authorization_info.permission', 'authorizationinfo.granted': 'authorization_info.granted', 'authorizationinfo.resource': 'authorization_info.resource' };
const GCP_NATIVE = Object.fromEntries(Object.entries(GCP_FILEBEAT).map(([a, b]) => [b, a]));
/** Journal d'audit GCP sous ses trois nommages, que les règles SigmaHQ mélangent : objet natif (« protoPayload.x »),
 *  export Splunk (« data.protoPayload.x », « data.x »), Filebeat / Elastic (« gcp.audit.x ») ; chaque champ reçoit en
 *  alias caché les noms absents, et Workspace transmis à Cloud Logging les noms des règles « admin » (eventService,
 *  eventName). « logName » et « resource.* », champs de l'entrée de journal, sont aussi donnés sous « protoPayload »
 *  où une règle SigmaHQ les cherche. */
function gcpAliases(f: Fields): void {
  const put = (k: string, v: string[]) => { if (!f.has(fieldKey(k))) for (const s of v) addAlias(f, k, s); };
  for (const [k, v] of [...f.entries()]) {
    const bare = k.startsWith('data.') ? k.slice(5) : k;
    if (k !== bare) put(bare, v);
    if (bare === 'logname' || bare.startsWith('resource.')) { put(`data.${bare}`, v); put(`protoPayload.${bare}`, v); put(`data.protoPayload.${bare}`, v); continue; }
    const pp = bare.startsWith('protopayload.') ? bare.slice(13) : bare.startsWith('gcp.audit.') ? GCP_NATIVE[bare.slice(10)] : undefined;
    if (pp === undefined) continue;
    put(`protoPayload.${pp}`, v); put(`data.protoPayload.${pp}`, v);
    if (GCP_FILEBEAT[pp]) put(`gcp.audit.${GCP_FILEBEAT[pp]}`, v);
    if (pp === 'servicename') put('eventService', v);
    if (pp === 'metadata.event.eventname') put('eventName', v);
  }
}
/** Noms d'autres schémas répandus, ajoutés en alias cachés : Filebeat et exports Splunk (GCP), rapports Workspace,
 *  propriétés Azure promues comme dans Log Analytics, OCSF ramené aux noms CloudTrail. */
function productAliases(p: Product, o: Record<string, any>, f: Fields): void {
  const al = (k: string, v: unknown) => { if (v !== undefined && v !== null && v !== '') for (const s of vals(v)) addAlias(f, k, s); };
  const params = (l: unknown) => { for (const x of Array.isArray(l) ? l : []) if (isMap(x) && x.name !== undefined) al(String(x.name), x.value ?? x.multiValue ?? x.boolValue ?? x.intValue ?? x.multiIntValue ?? x.messageValue); };
  if (p.product === 'gcp') {
    const pp = o.protoPayload;
    // Workspace transmis à Cloud Logging : paramètres de l'événement sous leur nom (« new_value », « setting_name »…)
    if (isMap(pp)) for (const ev of Array.isArray(pp.metadata?.event) ? pp.metadata.event : isMap(pp.metadata?.event) ? [pp.metadata.event] : []) if (isMap(ev)) params(ev.parameter);
    if (typeof o.kind === 'string') {
      // Rapports d'activité (Admin SDK) : service, nom d'événement et paramètres sous les deux styles des règles SigmaHQ
      const svc = `${String(o.id?.applicationName ?? 'admin')}.googleapis.com`;
      al('eventService', svc); al('protoPayload.serviceName', svc);
      for (const ev of Array.isArray(o.events) ? o.events : isMap(o.event) ? [o.event] : []) if (isMap(ev)) { al('eventName', ev.name); al('protoPayload.metadata.event.eventName', ev.name); params(ev.parameters); }
    }
    gcpAliases(f);
  }
  if (p.product === 'azure') {
    // Format Event Hub : { value, localizedValue } → valeur ; propriétés promues comme les colonnes de Log Analytics
    for (const [k, v] of Object.entries(o)) if (isMap(v) && 'value' in v && !isMap(v.value)) al(k, v.value);
    if (isMap(o.properties)) flatten(o.properties, (path, v) => addAlias(f, path, v));
  }
  if (p.ocsf) {
    const user = o.actor?.user ?? o.identity?.user ?? {}, sess = o.actor?.session ?? o.identity?.session ?? {}, arn = [user.uid, user.uuid].find((x) => typeof x === 'string' && x.startsWith('arn:'));
    al('eventName', o.api?.operation); al('eventSource', o.api?.service?.name); al('awsRegion', o.cloud?.region); al('sourceIPAddress', o.src_endpoint?.ip); al('userAgent', o.http_request?.user_agent);
    al('userIdentity.type', user.type); al('userIdentity.arn', arn); al('userIdentity.accountId', user.account?.uid ?? user.account_uid); al('userIdentity.userName', user.name);
    al('errorCode', o.api?.response?.error); al('errorMessage', o.api?.response?.message); al('eventType', o.metadata?.event_code);
    const mfa = sess.is_mfa ?? sess.mfa; if (typeof mfa === 'boolean') al('additionalEventData.MFAUsed', mfa ? 'Yes' : 'No');
    for (const [k, v] of [['requestParameters', o.api?.request?.data], ['responseElements', o.api?.response?.data]] as const) {
      if (typeof v === 'string' && /^\s*[{[]/.test(v)) { try { flatten(JSON.parse(v), (path, s) => addAlias(f, `${k}.${path}`, s)); } catch { al(k, v); } } else if (isMap(v)) flatten(v, (path, s) => addAlias(f, `${k}.${path}`, s)); else al(k, v);
    }
    // « unmapped » : champs CloudTrail d'origine gardés tels quels par la conversion OCSF
    for (const u of Array.isArray(o.unmapped) ? o.unmapped : []) if (isMap(u) && typeof u.key === 'string') al(u.key, u.value);
    if (isMap(o.unmapped)) flatten(o.unmapped, (path, s) => addAlias(f, path, s));
  }
}
/** Date d'un objet JSON : champs usuels (Kubernetes, CloudTrail, Elastic, GCP, Azure, Okta, M365, GitHub, Log Analytics,
 *  Zeek, OCSF), rapports Workspace (« id.time »), exports Splunk (« _time »), OpenCanary (« utc_time »). */
const timeOf = (o: Record<string, any>) => iso(o.requestReceivedTimestamp ?? o.eventTime ?? o['@timestamp'] ?? o.timestamp ?? o.time ?? o.published ?? o.CreationTime ?? o.created_at ?? o.TimeGenerated ?? o.ts ?? (isMap(o.id) ? o.id.time : undefined) ?? o._time ?? o.utc_time ?? o.local_time ?? o.receiveTimestamp);
/** Enveloppes de lots : CloudTrail « Records », Azure « records », Microsoft Graph « value », Kubernetes « items »
 *  (…List), Elasticsearch « hits.hits[]._source ». */
function unwrap(v: Record<string, any>): { key: string; list: unknown[] } | null {
  if (Array.isArray(v.Records)) return { key: 'Records', list: v.Records };
  if (Array.isArray(v.records)) return { key: 'records', list: v.records };
  if (Array.isArray(v.value) && Object.keys(v).every((k) => k === 'value' || k.startsWith('@odata'))) return { key: 'value', list: v.value };
  if (Array.isArray(v.items) && typeof v.kind === 'string' && /List$/.test(v.kind)) return { key: 'items', list: v.items };
  if (isMap(v.hits) && Array.isArray(v.hits.hits)) return { key: 'hits.hits', list: v.hits.hits.map((h: unknown) => (isMap(h) && isMap(h._source) ? h._source : h)) };
  return null;
}
/** Valeurs JSON de premier niveau d'un tampon, sans en faire une seule chaîne : objets bout à bout (lignes JSON, objets
 *  indentés, sortie evtx_dump avec ses lignes « Record N »), éléments d'un tableau englobant. Le texte hors objets et les
 *  objets invalides sont comptés. */
function* jsonValues(b: Buffer, sk: Record<string, number>, at: { pos: number } = { pos: 0 }): Generator<{ o: unknown; ref: string }> {
  const n = b.length;
  let i = 0, line = 1, inArray = false, idx = 0, junk = 0, ex = '', rec = '';
  const eol = (from: number) => { const e = b.indexOf(10, from); return e < 0 ? n : e; };
  while (i < n) {
    const c = b[i];
    if (c === 0x0a) { line++; i++; continue; }
    if (c === 0x20 || c === 0x09 || c === 0x0d || c === 0x2c) { i++; continue; }
    if (c === 0x5b && !inArray) { inArray = true; i++; continue; }
    if (c === 0x5d && inArray) { inArray = false; i++; continue; }
    if (c === 0x7b || c === 0x5b) {
      const s = i, sl = line;
      let depth = 0, str = false, ok = false;
      for (; i < n; i++) {
        const ch = b[i];
        if (str) { if (ch === 0x5c) { i++; continue; } if (ch === 0x22) str = false; else if (ch === 0x0a) break; continue; }
        if (ch === 0x22) str = true;
        else if (ch === 0x7b || ch === 0x5b) depth++;
        else if (ch === 0x7d || ch === 0x5d) { if (--depth === 0) { i++; ok = true; break; } }
        else if (ch === 0x0a) line++;
      }
      if (!ok) { bump(sk, 'objets JSON tronqués ou invalides (lecture reprise à la ligne suivante)'); i = eol(s) + 1; line = sl + 1; continue; }
      let v: unknown;
      try { v = JSON.parse(b.toString('utf8', s, i)); } catch { bump(sk, 'objets JSON invalides'); continue; }
      at.pos = i;
      yield { o: v, ref: rec ? `${rec} (ligne ${sl})` : inArray ? `élément ${++idx} (ligne ${sl})` : `ligne ${sl}` };
      rec = '';
      continue;
    }
    // Texte hors objet : séparateur « Record N » d'evtx_dump (repris comme référence), autre texte compté
    const e = eol(i), seg = b.toString('utf8', i, Math.min(e, i + 256)).trim(), m = seg.match(/^Record (\d+)$/);
    if (m) rec = `enregistrement ${m[1]}`;
    else if (inArray) { bump(sk, 'valeurs d’un tableau JSON qui ne sont pas des objets'); const k = b.indexOf(0x2c, i); i = k < 0 || k > e ? e : k + 1; continue; }
    else if (seg) { junk++; ex ||= seg.slice(0, 60); }
    i = e;
  }
  if (junk) bump(sk, `lignes hors objets JSON (par exemple « ${ex} »)`, junk);
}
/** Objets d'une valeur JSON de premier niveau : tableau → éléments ; enveloppe de lot → ses éléments ; résultat d'export
 *  Splunk → son « _raw » (JSON ou XML Windows) ou ses champs ; objet → lui-même. */
function* expand(x: { o: unknown; ref: string }): Generator<{ o: unknown; ref: string }> {
  if (Array.isArray(x.o)) { let k = 0; for (const o of x.o) yield { o, ref: `${x.ref}, élément ${++k}` }; return; }
  if (isMap(x.o) && isMap(x.o.result) && ('preview' in x.o || 'lastrow' in x.o || 'offset' in x.o)) {
    const res = x.o.result, raw = typeof res._raw === 'string' ? res._raw : undefined;
    if (raw && /^\s*[{[]/.test(raw)) { try { yield* expand({ o: JSON.parse(raw), ref: `${x.ref} (_raw)` }); return; } catch { /* _raw qui n'est pas du JSON : champs du résultat */ } }
    if (raw && /<Event[\s>]/.test(raw) && /<System>/.test(raw)) { yield { o: { __xml: raw }, ref: `${x.ref} (_raw)` }; return; }
    yield { o: res, ref: x.ref };
    return;
  }
  const w = isMap(x.o) ? unwrap(x.o) : null;
  if (w) { let k = 0; for (const o of w.list) yield { o, ref: `${x.ref}, ${w.key}[${k++}]` }; return; }
  yield x;
}
function jsonLog(b: Buffer, sk: Record<string, number>, shapes: Record<string, number>, notes: string[], at: { pos: number }): SigmaLog | null {
  const sample: Record<string, any>[] = [];
  for (const x of jsonValues(b, {})) { for (const y of expand(x)) if (isMap(y.o)) sample.push(y.o); if (sample.length >= 200) break; }
  if (!sample.length) return null;
  const win = sample.filter((o) => winShape(o)).length, prods = new Map<string, { n: number; p: Product }>();
  for (const o of sample) { const p = winShape(o) ? null : jsonProduct(o); if (p) prods.set(p.product, { n: (prods.get(p.product)?.n ?? 0) + 1, p }); }
  const top = [...prods.values()].sort((a, c) => c.n - a.n)[0];
  const windows = win > 0 && win >= sample.length / 2, product = !windows && top && top.n >= sample.length / 2 ? top.p : null;
  const log: LogKind = windows ? { kind: 'windows' } : product?.product === 'kubernetes' ? { kind: 'kubernetes', product: 'kubernetes' } : { kind: 'json', ...(product ? { product: product.product } : {}) };
  return {
    log, format: windows ? 'événements Windows en JSON' : product ? `journal JSON ${product.name}` : 'journal JSON', skipped: sk, shapes, notes, size: b.length, at,
    events: (function* () {
      for (const x of jsonValues(b, sk, at)) for (const { o, ref } of expand(x)) {
        if (!isMap(o)) { bump(sk, 'valeurs JSON qui ne sont pas des objets'); continue; }
        if (windows) {
          const w = winJsonFields(o, sk);
          if (w) { bump(shapes, w.shape); yield { fields: w.fields, ref, ...(w.time ? { time: w.time } : {}) }; continue; }
          bump(shapes, 'objet JSON qui n’est pas un événement Windows (champs JSON tels quels)');
        }
        const p = jsonProduct(o), f = jsonFields(o, sk);
        if (p) productAliases(p, o, f);
        if (!windows) bump(shapes, p ? p.name : 'objet JSON (champs pointés)');
        const time = timeOf(o);
        yield { fields: f, ref, ...(time ? { time } : {}), ...(p?.service ? { service: p.service } : {}) };
      }
    })(),
  };
}

// ───── Serveurs web et proxys ─────
const APACHE = /^(?:(\S+:\d+) )?(\S+) (\S+) (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}|-) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;
const SQUID = /^(\d+\.\d+)\s+(-?\d+)\s+(\S+)\s+([A-Za-z_]+)\/(\d{3})\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?/;
const MONTHS: Record<string, string> = { jan: '01', feb: '02', mar: '03', apr: '04', may: '05', jun: '06', jul: '07', aug: '08', sep: '09', oct: '10', nov: '11', dec: '12' };
/** « 10/Oct/2000:13:55:36 -0700 » → ISO. */
const apacheTime = (t: string) => { const m = t.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?: ([+-]\d{2})(\d{2}))?/); const mo = m && MONTHS[m[2].toLowerCase()]; return m && mo ? `${m[3]}-${mo}-${m[1]}T${m[4]}${m[5] ? `${m[5]}:${m[6]}` : 'Z'}` : undefined; };
const unApache = (s: string) => s.replace(/\\(x[0-9a-fA-F]{2}|.)/g, (_, e: string) => (e.length === 3 ? String.fromCharCode(parseInt(e.slice(1), 16)) : e));
/** URL → hôte, port, chemin, requête (sans normalisation : la règle voit l'URL telle qu'écrite). */
function urlParts(u: string): { scheme?: string; host?: string; port?: string; path: string; query?: string } {
  const m = u.match(/^([A-Za-z][\w+.-]*):\/\/([^/:?#]*)(?::(\d+))?([^?#]*)(?:\?([^#]*))?/);
  if (m) return { scheme: m[1], host: m[2], ...(m[3] ? { port: m[3] } : {}), path: m[4] || '/', ...(m[5] !== undefined ? { query: m[5] } : {}) };
  const hp = u.match(/^([^/:?#\s]+):(\d+)$/); // CONNECT hôte:port
  if (hp) return { host: hp[1], port: hp[2], path: '' };
  const q = u.indexOf('?');
  return q < 0 ? { path: u } : { path: u.slice(0, q), query: u.slice(q + 1) };
}
const extOf = (path: string) => path.match(/\.([A-Za-z0-9]{1,16})$/)?.[1] ?? '';
/** Champs Sigma « webserver » (noms W3C) : cs-uri-query porte la requête et l'URI complète (chemin + requête), les règles
 *  SigmaHQ employant les deux sens (« startswith: 'cmd=' » et « endswith: 'a.aspx' »). */
function webFields(rec: [string, string][]): Fields {
  const f = newFields(), get = (k: string) => rec.find(([n]) => n === k)?.[1];
  const stem = get('cs-uri-stem'), q = get('cs-uri-query');
  for (const [k, v] of rec) {
    if (k === 'cs-uri-query') continue;
    addField(f, k, v);
    if (k === 'cs-uri-stem') {
      const full = q !== undefined && q !== '' ? `${v}${q.startsWith('?') ? '' : '?'}${q}` : v;
      addField(f, 'cs-uri-query', full);
      if (q !== undefined && q !== '' && q !== full) addField(f, 'cs-uri-query', q.replace(/^\?/, ''));
      addAlias(f, 'cs-uri', full);
    }
  }
  if (stem === undefined && q !== undefined) addField(f, 'cs-uri-query', q);
  const ua = get('cs-user-agent'); if (ua !== undefined) addAlias(f, 'c-useragent', ua);
  const ref = get('cs-referer'); if (ref !== undefined) addAlias(f, 'cs-referrer', ref);
  return f;
}
/** Champs Sigma « proxy » : c-uri (URL complète), c-uri-stem, c-uri-query, c-uri-extension, cs-host, r-dns, c-useragent… */
function proxyFields(rec: [string, string][]): Fields {
  const f = newFields(), get = (k: string) => rec.find(([n]) => n === k)?.[1];
  let url = get('cs-uri') ?? get('c-uri');
  const host = get('cs-host') ?? get('r-host');
  if (url === undefined && (host !== undefined || get('cs-uri-path') !== undefined || get('cs-uri-stem') !== undefined)) {
    const scheme = get('cs-uri-scheme'), port = get('cs-uri-port'), path = get('cs-uri-path') ?? get('cs-uri-stem') ?? '', q = get('cs-uri-query');
    url = `${scheme ? `${scheme}://` : ''}${host ?? ''}${port && !['80', '443'].includes(port) ? `:${port}` : ''}${path}${q ? (q.startsWith('?') ? q : `?${q}`) : ''}`;
  }
  const u = url !== undefined ? urlParts(url) : undefined;
  for (const [k, v] of rec) if (k !== 'cs-uri' && k !== 'c-uri') addField(f, k, v);
  if (url !== undefined) {
    addField(f, 'c-uri', url); addAlias(f, 'cs-uri', url);
    if (u!.path) { addField(f, 'c-uri-stem', u!.path); const x = extOf(u!.path); if (x) addField(f, 'c-uri-extension', x); }
    if (u!.query !== undefined) addField(f, 'c-uri-query', u!.query);
    if (host === undefined && u!.host) addField(f, 'cs-host', u!.host);
  }
  const h = host ?? u?.host;
  if (h) addAlias(f, 'r-dns', h);
  const ua = get('c-useragent') ?? get('cs-user-agent'); if (ua !== undefined) { addAlias(f, 'c-useragent', ua); addAlias(f, 'cs-user-agent', ua); }
  const rip = get('r-ip') ?? get('s-supplier-ip'); if (rip !== undefined) addAlias(f, 'dst_ip', rip);
  const cip = get('c-ip'); if (cip !== undefined) addAlias(f, 'src_ip', cip);
  return f;
}
/** Ligne Apache ou Nginx (formats « common », « combined », « vhost_combined ») → enregistrement W3C. */
function apacheRec(m: RegExpMatchArray): { rec: [string, string][]; time?: string } {
  const [, vhost, ip, , user, ts, req, status, bytes, ref, ua] = m, rec: [string, string][] = [['c-ip', ip]];
  if (user !== '-') rec.push(['cs-username', user]);
  if (vhost) rec.push(['cs-host', vhost.replace(/:\d+$/, '')], ['s-port', vhost.replace(/^.*:/, '')]);
  const r = unApache(req), parts = r.match(/^(\S+) (\S+)(?: (HTTP\/[\d.]+))?$/);
  if (parts) { const u = urlParts(parts[2]); rec.push(['cs-method', parts[1]], ['cs-uri-stem', u.host !== undefined && u.scheme ? parts[2].replace(/\?.*$/, '') : u.path]); if (u.query !== undefined) rec.push(['cs-uri-query', u.query]); if (parts[3]) rec.push(['cs-version', parts[3]]); }
  else rec.push(['cs-uri-query', r]); // requête mal formée (sondes, octets bruts) : gardée telle quelle pour les règles
  if (status !== '-') rec.push(['sc-status', status]);
  rec.push(['sc-bytes', bytes === '-' ? '0' : bytes]);
  if (ref !== undefined && ref !== '-') rec.push(['cs-referer', unApache(ref)]);
  if (ua !== undefined && ua !== '-') rec.push(['cs-user-agent', unApache(ua)]);
  return { rec, time: apacheTime(ts) };
}
/** Ligne Squid (format natif) → enregistrement proxy. */
function squidRec(m: RegExpMatchArray): { rec: [string, string][]; time?: string } {
  const [, ts, , ip, action, status, bytes, method, url, user, hier, type] = m, rec: [string, string][] = [['c-ip', ip], ['s-action', action], ['sc-status', status], ['sc-bytes', bytes], ['cs-method', method], ['cs-uri', url]];
  if (user !== '-') rec.push(['cs-username', user]);
  // « HIER_DIRECT/203.0.113.9 » : code de hiérarchie, puis serveur contacté (adresse → r-ip, nom → s-supplier-name)
  const h = hier.match(/^([A-Za-z_]+)\/(.+)$/);
  if (h) { rec.push(['s-hierarchy', h[1]]); if (h[2] !== '-') rec.push(/^[\d.]+$|:/.test(h[2]) ? ['r-ip', h[2]] : ['s-supplier-name', h[2]]); } else rec.push(['s-hierarchy', hier]);
  if (type && type !== '-') rec.push(['rs(Content-Type)', type]);
  return { rec, time: iso(Number(ts)) };
}
/** Champs d'en-tête W3C → noms de la taxonomie Sigma (cs(User-Agent) → cs-user-agent…) ; « - » = absent. */
function w3cRec(names: string[], values: { v: string; quoted: boolean }[]): [string, string][] {
  const rec: [string, string][] = [];
  names.forEach((name, k) => {
    const x = values[k];
    if (!x || (x.v === '-' && !x.quoted)) return;
    const n = name.toLowerCase();
    if (n === 'cs(user-agent)') rec.push(['cs-user-agent', x.quoted ? x.v : x.v.replace(/\+/g, ' ')]); // IIS écrit les espaces en « + »
    else if (n === 'cs(referer)') rec.push(['cs-referer', x.v]);
    else if (n === 'cs(cookie)') rec.push(['cs-cookie', x.v]);
    else rec.push([name, x.v]);
  });
  return rec;
}
const W3C_PROXY = /^(s-action|cs-uri-scheme|cs-categories|sc-filter-result|r-ip|rs-status|s-supplier-name|s-supplier-ip|s-hierarchy|cs-uri|x-.*)$/i;

// ───── Lecture ─────
/** Texte UTF-8 (UTF-16 et BOM convertis) ; null si binaire. */
function asText(b: Buffer, notes: string[]): Buffer | null {
  const conv = (s: () => string, what: string) => { try { const t = Buffer.from(s(), 'utf8'); notes.push(`${what} converti en UTF-8`); return t; } catch (e: any) { throw new Error(`journal en ${what} trop grand pour être converti (${e.message}) : convertissez-le en UTF-8`); } };
  if (b[0] === 0xff && b[1] === 0xfe) return conv(() => b.toString('utf16le', 2), 'UTF-16LE');
  if (b[0] === 0xfe && b[1] === 0xff) return conv(() => { const c = Buffer.from(b.subarray(2, 2 + ((b.length - 2) & ~1))); c.swap16(); return c.toString('utf16le'); }, 'UTF-16BE');
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.subarray(3);
  const n = Math.min(b.length & ~1, 4096);
  let z0 = 0, z1 = 0;
  for (let i = 0; i < n; i += 2) { if (b[i] === 0) z0++; if (b[i + 1] === 0) z1++; }
  if (n >= 64 && z1 > n * 0.45 && z0 < n * 0.05) return conv(() => b.toString('utf16le'), 'UTF-16LE (sans BOM)');
  const m = Math.min(b.length, 65536);
  let ctl = 0;
  for (let i = 0; i < m; i++) { const c = b[i]; if (c < 9 || (c > 13 && c < 32 && c !== 27)) ctl++; }
  return ctl > m * 0.01 ? null : b;
}
const kvCount = (s: string) => (s.match(/(?:^|[\s>])[A-Za-z_][\w.-]*=/g) ?? []).length;
function kvFields(s: string): Fields {
  const f = newFields();
  for (const m of s.matchAll(/([A-Za-z_][\w.-]*)=("((?:[^"\\]|\\.)*)"|(\S*))/g)) addField(f, m[1], m[3] !== undefined ? m[3].replace(/\\(.)/g, '$1') : m[4]);
  return f;
}

/** Événements d'un journal pour Sigma, format reconnu au contenu. */
export function sigmaEvents(input: Buffer): SigmaLog {
  const skipped: Record<string, number> = {}, shapes: Record<string, number> = {}, notes: string[] = [], at = { pos: 0 };
  let b = input;
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) {
    try { b = gunzipSync(b, { maxOutputLength: GZ_MAX }); } catch (e: any) { throw new Error(/maxOutputLength|larger than|too large/i.test(String(e.message)) ? `journal gzip de plus de ${GZ_MAX / 2 ** 30} Gio une fois décompressé : décompressez-le et découpez-le` : `journal gzip illisible : ${e.message}`); }
    notes.push(`journal compressé en gzip, décompressé (${b.length} octets)`);
  }
  if (b.length >= 8 && b.toString('latin1', 0, 7) === 'ElfFile') {
    const st = evtxStats();
    return {
      log: { kind: 'windows' }, format: 'journal Windows EVTX', skipped, shapes, notes, size: b.length, at,
      events: (function* () {
        for (const e of parseEvtx(b, st)) { at.pos = st.pos ?? at.pos; if (e.xml.startsWith('<!--')) continue; yield { fields: evtxFields(e.xml), ref: `enregistrement ${e.id}`, ...(e.time ? { time: e.time } : {}) }; }
        at.pos = b.length;
        for (const [label, n] of evtxGaps(st)) bump(skipped, label, n);
        shapes['enregistrements EVTX'] = st.records - st.unreadable;
      })(),
    };
  }
  const t = asText(b, notes);
  if (!t) throw new Error('journal non reconnu : ni EVTX, ni texte (JSON, XML, auditd, syslog, journal web ou proxy, clé=valeur…)');
  b = t;
  const head = b.toString('utf8', 0, Math.min(b.length, 1 << 20)), sample: string[] = [];
  for (const l of head.split(/\r?\n/)) { if (l.trim() && !l.startsWith('#')) sample.push(l); if (sample.length >= 50) break; }
  const ratio = (f: (l: string) => boolean) => (sample.length ? sample.filter(f).length / sample.length : 0);
  const base = { skipped, shapes, notes, size: b.length, at };

  // JSON : « { » ou « [ » en tête, ou sortie d'evtx_dump (« Record 1 » puis un objet)
  if (/^\s*[{[]/.test(head) || /^\s*Record \d+\r?\n\s*[{[]/.test(head)) { const r = jsonLog(b, skipped, shapes, notes, at); if (r) return r; }

  if (/<Event[\s>]/.test(head) && /<System>/.test(head)) {
    let linux = 0, total = 0;
    for (const m of head.matchAll(/<Event[\s>][\s\S]*?<\/Event>/g)) { total++; if (/<Channel>\s*Linux-Sysmon\//i.test(m[0])) linux++; if (total >= 50) break; }
    if (linux && linux >= total / 2) return {
      ...base, log: { kind: 'linux', product: 'linux' }, format: 'journal Linux (syslog) avec événements Sysmon pour Linux',
      events: (function* () {
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          const a = s.search(/<Event[\s>]/), z = s.lastIndexOf('</Event>');
          if (a >= 0 && z > a) { const f = evtxFields(s.slice(a, z + 8)); bump(shapes, 'événement Sysmon pour Linux'); yield { fields: f, ref: `ligne ${n}`, text: [s], product: 'linux', service: 'syslog', ...(f.get('timecreated') ? { time: f.get('timecreated')![0] } : {}) }; continue; }
          const lp = lineProduct(s), time = leadTime(s);
          bump(shapes, lp.shape);
          yield { fields: newFields(), ref: `ligne ${n}`, text: [s], ...(lp.product ? { product: lp.product } : {}), ...(lp.service ? { service: lp.service } : {}), ...(time ? { time } : {}) };
        }
      })(),
    };
    return {
      ...base, log: { kind: 'windows' }, format: 'événements Windows en XML (rendu de Splunk, wevtutil, Get-WinEvent)',
      events: (function* () { let k = 0; for (const { xml, line } of xmlBlocks(b, skipped, at)) { const f = evtxFields(xml); bump(shapes, 'événement Windows en XML'); yield { fields: f, ref: `événement ${++k} (ligne ${line})`, ...(f.get('timecreated') ? { time: f.get('timecreated')![0] } : {}) }; } })(),
    };
  }

  if (ratio((l) => AUDITD.test(l)) >= 0.5) return {
    ...base, log: { kind: 'auditd', product: 'linux' }, format: 'journal auditd',
    events: (function* () {
      for (const { s, n } of lines(b, at)) {
        if (!s.trim()) continue;
        const f = auditdFields(s);
        if (!f) { bump(skipped, 'lignes qui ne sont pas des enregistrements auditd'); continue; }
        bump(shapes, 'enregistrement auditd');
        const sec = s.match(/msg=audit\((\d+)\.\d+:/)?.[1];
        yield { fields: f, ref: `ligne ${n}`, ...(sec ? { time: new Date(Number(sec) * 1000).toISOString() } : {}) };
      }
    })(),
  };

  if (/^#separator /m.test(head) && /^#fields\t/m.test(head)) return {
    ...base, log: { kind: 'json', product: 'zeek' }, format: 'journal Zeek (TSV)',
    events: (function* () {
      let sep = '\t', set = ',', empty = '(empty)', unset = '-', path = '', names: string[] = [], types: string[] = [];
      const unesc = (s: string) => s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
      for (const { s, n } of lines(b, at)) {
        if (!s.trim()) continue;
        if (s.startsWith('#')) {
          const k = s.split(/\s/, 1)[0], v = s.slice(k.length + 1);
          if (k === '#separator') sep = unesc(v.trim()); else if (k === '#set_separator') set = v.split(sep)[0]; else if (k === '#empty_field') empty = v.split(sep)[0]; else if (k === '#unset_field') unset = v.split(sep)[0]; else if (k === '#path') path = v.split(sep)[0]; else if (k === '#fields') names = s.split(sep).slice(1); else if (k === '#types') types = s.split(sep).slice(1);
          continue;
        }
        if (!names.length) { bump(skipped, 'lignes Zeek avant l’en-tête #fields'); continue; }
        const vs = s.split(sep);
        if (vs.length !== names.length) { bump(skipped, 'lignes Zeek dont le nombre de valeurs diffère de #fields'); continue; }
        const f = newFields();
        names.forEach((name, k) => { const v = vs[k]; if (v === unset) return; if (v === empty) { addField(f, name, ''); return; } if (/^(set|vector)\[/.test(types[k] ?? '')) for (const x of v.split(set)) addField(f, name, x); else addField(f, name, v); });
        bump(shapes, `Zeek ${path || '(sans #path)'}`);
        const ts = Number(f.get('ts')?.[0]);
        yield { fields: f, ref: `ligne ${n}`, ...(path ? { service: path } : {}), ...(Number.isFinite(ts) && ts > 0 ? { time: iso(ts) } : {}) };
      }
    })(),
  };

  if (/^#Fields:/m.test(head)) {
    const first = head.match(/^#Fields:(.*)$/m)![1].trim().split(/\s+/), proxy = first.some((x) => W3C_PROXY.test(x));
    return {
      ...base, log: { kind: proxy ? 'proxy' : 'webserver' }, format: proxy ? 'journal de proxy W3C (ELFF)' : 'journal de serveur web W3C (IIS…)',
      events: (function* () {
        let names: string[] = [];
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          if (s.startsWith('#')) { if (s.startsWith('#Fields:')) names = s.slice(8).trim().split(/\s+/); else bump(shapes, 'directives W3C (#Software, #Date…), sans événement'); continue; }
          if (!names.length) { bump(skipped, 'lignes W3C avant l’en-tête #Fields'); continue; }
          const values = [...s.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => (m[1] !== undefined ? { v: m[1], quoted: true } : { v: m[2], quoted: false }));
          if (values.length !== names.length) { bump(shapes, 'ligne W3C dont le nombre de valeurs diffère de #Fields (texte seul)'); yield { fields: newFields(), ref: `ligne ${n}`, text: [s] }; continue; }
          const rec = w3cRec(names, values), get = (k: string) => rec.find(([x]) => x === k)?.[1];
          bump(shapes, proxy ? 'requête de proxy (W3C)' : 'requête web (W3C)');
          const d = get('date'), tm = get('time');
          yield { fields: proxy ? proxyFields(rec) : webFields(rec), ref: `ligne ${n}`, text: [s], ...(d && tm ? { time: `${d}T${tm}Z` } : {}) };
        }
      })(),
    };
  }

  const web = ratio((l) => APACHE.test(l)), squid = ratio((l) => SQUID.test(l));
  if (web >= 0.5 || squid >= 0.5) {
    const isWeb = web >= squid;
    return {
      ...base, log: { kind: isWeb ? 'webserver' : 'proxy' }, format: isWeb ? 'journal d’accès Apache ou Nginx' : 'journal d’accès Squid',
      events: (function* () {
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          const m = s.match(isWeb ? APACHE : SQUID);
          if (!m) { bump(shapes, 'ligne non reconnue (texte seul)'); yield { fields: newFields(), ref: `ligne ${n}`, text: [s] }; continue; }
          const { rec, time } = isWeb ? apacheRec(m) : squidRec(m);
          bump(shapes, isWeb ? 'requête web' : 'requête de proxy');
          yield { fields: isWeb ? webFields(rec) : proxyFields(rec), ref: `ligne ${n}`, text: [s], ...(time ? { time } : {}) };
        }
      })(),
    };
  }

  if (ratio((l) => kvCount(l) >= 3) >= 0.5) {
    const forti = sample.some((l) => /\bdevname=/.test(l) && /\blogid=/.test(l));
    return {
      ...base, log: { kind: 'kv', ...(forti ? { product: 'fortigate' } : {}) }, format: forti ? 'journal FortiGate (clé=valeur)' : 'journal clé=valeur',
      events: (function* () {
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          if (kvCount(s) < 1) { bump(shapes, 'ligne sans clé=valeur (texte seul)'); yield { fields: newFields(), ref: `ligne ${n}`, text: [s] }; continue; }
          const f = kvFields(s), d = f.get('date')?.[0], tm = f.get('time')?.[0], type = forti ? f.get('type')?.[0] : undefined;
          bump(shapes, 'ligne clé=valeur');
          yield { fields: f, ref: `ligne ${n}`, text: [s], ...(type ? { service: type } : {}), ...(d && tm ? { time: `${d}T${tm}` } : leadTime(s) ? { time: leadTime(s) } : {}) };
        }
      })(),
    };
  }

  return {
    ...base, log: { kind: 'text' }, format: 'journal texte (une ligne = un événement ; règles à mots-clés seulement, produit reconnu ligne à ligne : syslog, Cisco)',
    events: (function* () {
      for (const { s, n } of lines(b, at)) {
        if (!s.trim()) continue;
        const lp = lineProduct(s), time = leadTime(s);
        bump(shapes, lp.shape);
        yield { fields: newFields(), ref: `ligne ${n}`, text: [s], ...(lp.product ? { product: lp.product } : {}), ...(lp.service ? { service: lp.service } : {}), ...(time ? { time } : {}) };
      }
    })(),
  };
}
