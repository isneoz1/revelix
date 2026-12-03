// Moteur de règles Sigma hors ligne (spécification Sigma 2.0) : sélections, listes de mots-clés (modificateurs compris,
// « '|all': […] »), modificateurs de champs, conditions (and, or, not, parenthèses, « 1 of », « all of », « them »),
// sources de journaux (Windows, Sysmon pour Linux, auditd, Kubernetes, journaux nuage, Zeek, serveurs web, proxys,
// texte) et « pipelines » pySigma (renommage de champs, conditions ajoutées, changement de source). Ce qui n'est pas pris
// en charge (agrégations, corrélations, « expand », modificateurs ou transformations inconnus) est compté et dit : une
// règle qu'on ne sait pas évaluer n'est jamais présentée comme « sans correspondance ». Les lecteurs de journaux sont
// dans sigmalogs.ts.
import { parseYaml } from './yaml.ts';

/** Champs d'un événement : clés sans casse (correspondance sans casse, comme les moteurs Sigma usuels), valeurs
 *  multiples permises ; « names » garde le nom d'origine des champs affichés (les alias cachés n'y figurent pas). */
export type Fields = Map<string, string[]> & { names: Map<string, string> };
export const newFields = (): Fields => Object.assign(new Map<string, string[]>(), { names: new Map<string, string>() });
/** Clé de correspondance d'un nom de champ : sans casse ni espaces (« Source Name » de Windows Defender = SourceName). */
export const fieldKey = (k: string) => k.toLowerCase().replace(/\s+/g, '');
export function addField(f: Fields, k: string, v: string): void { const key = fieldKey(k), l = f.get(key); if (l) l.push(v); else f.set(key, [v]); if (!f.names.has(key)) f.names.set(key, k); }
/** Alias caché (chemin JSON d'origine, nom d'un autre schéma) : lu par les règles et les pipelines, jamais affiché, et
 *  jamais ajouté quand un champ affiché porte déjà ce nom. */
export function addAlias(f: Fields, k: string, v: string): void { const key = fieldKey(k), l = f.get(key); if (!l) f.set(key, [v]); else if (!f.names.has(key)) l.push(v); }
/** Événement : champs, référence dans le journal, date, texte brut (mots-clés), produit et service quand la ligne ou
 *  l'objet les révèle (taxonomie Sigma : « cisco », « linux » / « sshd »…, « zeek » / « dns »…). */
export interface SigmaEvent { fields: Map<string, string[]> & { names?: Map<string, string> }; ref: string; time?: string; text?: string[]; service?: string; product?: string }
/** Champs montrés d'un événement : noms d'origine, alias cachés exclus, valeurs vides omises. */
/** Champs d'un événement montrés en exemple : d'abord ceux que lit la règle (`first`), puis tous les autres. */
export function shownFields(e: SigmaEvent, first: string[] = []): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {}, names = e.fields.names;
  const put = (k: string) => { const v = e.fields.get(k); if (!v || (names && !names.has(k)) || !v.some((s) => s !== '')) return; const n = names?.get(k) ?? k; if (!(n in out)) out[n] = v.length === 1 ? v[0] : v; };
  for (const f of first) put(fieldKey(f));
  for (const k of e.fields.keys()) put(k);
  return out;
}
export interface SigmaRule {
  title: string; id?: string; level: string; status?: string; tags: string[]; description?: string; falsepositives?: string[];
  logsource: { product?: string; category?: string; service?: string }; file: string;
  match?: (e: SigmaEvent) => boolean; unsupported?: string;
  /** Champs lus par la règle (noms après pipeline) ; vide pour une règle de mots-clés seulement. */
  fields: string[];
  /** Transformations de pipeline appliquées à la règle (identifiants ou types). */
  piped?: string[];
}
export const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'];
const isMap = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ───── Valeurs et modificateurs ─────
/** Comparateur d'une valeur Sigma (expression régulière, ou recherche par segments sans retour arrière). */
interface Matcher { test(s: string): boolean }
const reCache = new Map<string, Matcher>();
/** windash : tiret, barre oblique, demi-cadratin, cadratin, barre horizontale ; position = « - » ou « / » précédé d'un
 *  caractère qui n'est pas de mot (ou du début) et suivi d'un caractère de mot (« \B[-/]\b » de pySigma). */
const WINDASH = ['-', '/', '–', '—', '―'];
const WINDASH_AT = /(?<!\w)[-/](?=\w)/g;
/** Marque d'une position windash dans une valeur (caractère d'usage privé, lu comme tel seulement avec « dash »). */
const WINDASH_MARK = String.fromCharCode(0xe000), WINDASH_CLASS = '[-/\\u2013\\u2014\\u2015]';
/** Valeur Sigma avec jokers (« * », « ? », échappés par « \ ») → comparateur. Les jokers de bord sont redondants et
 *  retirés (« *x* » en égalité = contient x, « x* » = commence par x). Sans « * » interne : une expression régulière sans
 *  quantificateur (longueur fixe, aucun retour arrière à craindre). Avec des « * » internes et sans « ? » : recherche des
 *  segments littéraux l'un après l'autre (premier ancré au début, dernier à la fin selon le mode), linéaire : une
 *  expression à quantificateurs ferait, sur les longues lignes, assez de retours arrière pour que V8 la bascule pour de
 *  bon vers son moteur linéaire lent (objet gardé en cache : chaque analyse suivante ralentissait). Avec « ? » et « * »
 *  internes (rare) : expression régulière à jokers paresseux. « dash » : les marques windash de la valeur deviennent une
 *  classe de caractères. */
function wildcard(v: string, cased: boolean, mode: 'eq' | 'contains' | 'startswith' | 'endswith', dash = false): Matcher {
  const key = `${cased ? 1 : 0}${dash ? 1 : 0}${mode}${v}`;
  let r = reCache.get(key);
  if (r) return r;
  const toks: string[] = []; // « * », « ? », « ~ » (position windash) ou un caractère littéral précédé de « = »
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === '\\' && (v[i + 1] === '*' || v[i + 1] === '?' || v[i + 1] === '\\')) { toks.push('=' + v[++i]); continue; }
    toks.push(c === '*' || c === '?' ? c : dash && c === WINDASH_MARK ? '~' : '=' + c);
  }
  let m = mode;
  if (toks[0] === '*') { while (toks[0] === '*') toks.shift(); m = m === 'eq' ? 'endswith' : m === 'startswith' ? 'contains' : m; }
  if (toks.length && toks[toks.length - 1] === '*') { while (toks[toks.length - 1] === '*') toks.pop(); m = m === 'eq' ? 'startswith' : m === 'endswith' ? 'contains' : m; }
  // Littéraux échappés, « * » et « ? » compris (venus de « \* » et « \? ») ; « - » et « / » ne sont pas spéciaux hors
  // classe (et leur échappement est interdit en mode Unicode)
  const re = (l: string[]) => l.map((t) => (t === '*' ? '[\\s\\S]*?' : t === '?' ? '[\\s\\S]' : t === '~' ? WINDASH_CLASS : t.slice(1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('');
  const flags = cased ? 'u' : 'iu';
  if (!toks.length) r = m === 'eq' ? { test: (s) => s === '' } : { test: () => true };
  else if (!toks.includes('*') || toks.includes('?')) {
    const pre = m === 'contains' || m === 'endswith' ? '' : '^', post = m === 'contains' || m === 'startswith' ? '' : '$';
    r = new RegExp(pre + re(toks) + post, flags);
  } else r = segments(toks, m, flags, re);
  if (reCache.size > 50_000) reCache.clear();
  reCache.set(key, r);
  return r;
}
/** Segments littéraux séparés par « * » (chacun de longueur fixe : un caractère par élément) cherchés dans l'ordre, au
 *  plus tôt : premier ancré au début (égalité, « commence par »), dernier à la fin (égalité, « finit par »), les autres
 *  entre les deux sans chevauchement. Au plus tôt suffit : à longueur fixe, la première occurrence est aussi celle qui
 *  finit le plus tôt, et laisse donc le plus de place aux suivantes. */
function segments(toks: string[], m: 'eq' | 'contains' | 'startswith' | 'endswith', flags: string, re: (l: string[]) => string): Matcher {
  const segs: string[][] = [[]];
  for (const t of toks) if (t === '*') { if (segs[segs.length - 1].length) segs.push([]); } else segs[segs.length - 1].push(t);
  const atStart = m === 'eq' || m === 'startswith', atEnd = m === 'eq' || m === 'endswith';
  const first = atStart ? new RegExp(re(segs[0]), flags + 'y') : null;
  const lastLen = segs[segs.length - 1].length, last = atEnd ? new RegExp(re(segs[segs.length - 1]), flags + 'y') : null;
  const mids = segs.slice(atStart ? 1 : 0, atEnd ? -1 : undefined).map((g) => new RegExp(re(g), flags + 'g'));
  return {
    test(s: string): boolean {
      let pos = 0, limit = s.length;
      if (first) { first.lastIndex = 0; const x = first.exec(s); if (!x) return false; pos = x[0].length; }
      if (last) { limit = s.length - lastLen; if (limit < pos) return false; last.lastIndex = limit; const x = last.exec(s); if (!x || x.index + x[0].length !== s.length) return false; }
      for (const g of mids) { g.lastIndex = pos; const x = g.exec(s); if (!x || x.index + x[0].length > limit) return false; pos = x.index + x[0].length; }
      return true;
    },
  };
}
const b64 = (d: Buffer) => d.toString('base64');
const enc = (v: string, how: string) => (how === 'utf16le' || how === 'wide' || how === 'utf16' ? Buffer.from(v, 'utf16le') : how === 'utf16be' ? Buffer.from(v, 'utf16le').swap16() : Buffer.from(v, 'utf8'));
/** base64offset (comme pySigma) : trois décalages, caractères partiels retirés au début et à la fin. */
function b64offsets(d: Buffer): string[] {
  const start = [0, 2, 3], end = [undefined, -3, -2];
  return [0, 1, 2].map((i) => b64(Buffer.concat([Buffer.alloc(i, 0x20), d])).slice(start[i], end[(d.length + i) % 3]));
}
function ipToBig(ip: string): { v: bigint; bits: number } | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) { const p = ip.split('.').map(Number); if (p.some((x) => x > 255)) return null; return { v: BigInt(((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]), bits: 32 }; }
  if (!ip.includes(':')) return null;
  const [h, t] = ip.split('::'), hs = h ? h.split(':') : [], ts = t !== undefined && t !== '' ? t.split(':') : [];
  if (ip.split('::').length > 2) return null;
  const parts = t !== undefined ? [...hs, ...Array(8 - hs.length - ts.length).fill('0'), ...ts] : hs;
  if (parts.length !== 8 || parts.some((x) => !/^[0-9a-f]{1,4}$/i.test(x))) return null;
  return { v: parts.reduce((a, x) => (a << 16n) + BigInt(parseInt(x, 16)), 0n), bits: 128 };
}
function cidr(net: string): ((ip: string) => boolean) | null {
  const [a, l] = net.split('/'), base = ipToBig(a), len = l === undefined ? base?.bits : Number(l);
  if (!base || len === undefined || !Number.isInteger(len) || len < 0 || len > base.bits) return null;
  const shift = BigInt(base.bits - len);
  return (ip: string) => { const x = ipToBig(ip.trim()); return !!x && x.bits === base.bits && (x.v >> shift) === (base.v >> shift); };
}
const KNOWN_MODS = new Set(['contains', 'startswith', 'endswith', 'all', 'base64', 'base64offset', 'utf16le', 'utf16be', 'utf16', 'wide', 'windash', 're', 'i', 'm', 's', 'cidr', 'gt', 'gte', 'lt', 'lte', 'exists', 'cased', 'fieldref']);
class Unsupported extends Error {}
/** Tout le texte d'un événement (mots-clés) : lignes brutes s'il y en a, sinon toutes les valeurs de champs. */
const allText = (e: SigmaEvent): string[] => e.text ?? [...e.fields.values()].flat();
/** Contexte de compilation d'une règle : renommage des champs (pipeline) et champs lus. */
interface Cx { route: (field: string) => string[] | null; fields: Set<string> }
/** Condition d'un champ : « Champ|mod|mod: valeur(s) » → prédicat sur l'événement ; null si le pipeline retire l'élément. */
function fieldCond(key: string, value: unknown, cx: Cx): ((e: SigmaEvent) => boolean) | null {
  const [field, ...mods] = key.split('|');
  for (const m of mods) if (!KNOWN_MODS.has(m)) throw new Unsupported(m === 'expand' ? 'modificateur « expand » (valeurs à substituer) non pris en charge' : `modificateur « ${m} » inconnu`);
  const has = (m: string) => mods.includes(m);
  const vals = Array.isArray(value) ? value : [value];
  let get: (e: SigmaEvent) => string[] | undefined, keys: string[] = [];
  if (field === '') {
    // Mots-clés avec modificateurs (« '|all': [a, b] », « '|re': … ») : cherchés dans tout l'événement
    if (has('exists') || has('fieldref')) throw new Unsupported(`modificateur « ${has('exists') ? 'exists' : 'fieldref'} » sans nom de champ`);
    if (vals.some((v) => v === null)) throw new Unsupported('mot-clé nul');
    get = allText;
  } else {
    const names = cx.route(field);
    if (names === null) return null;
    for (const n of names) cx.fields.add(n);
    keys = names.map(fieldKey);
    get = keys.length === 1 ? (e) => e.fields.get(keys[0]) : (e) => { let out: string[] | undefined; for (const k of keys) { const v = e.fields.get(k); if (v) out = out ? out.concat(v) : v; } return out; };
  }
  if (has('exists')) { const want = vals[0] === true || vals[0] === 'true' || vals[0] === 'yes'; return (e) => (get(e) !== undefined) === want; }
  if (has('fieldref')) {
    const others = vals.flatMap((v) => cx.route(String(v)) ?? []);
    for (const n of others) cx.fields.add(n);
    const ok = others.map(fieldKey);
    return (e) => { const mine = get(e) ?? []; return ok.some((o) => (e.fields.get(o) ?? []).some((x) => mine.some((y) => (has('cased') ? x === y : x.toLowerCase() === y.toLowerCase())))); };
  }
  // Chaque valeur d'origine → un prédicat sur une valeur de champ (variantes : windash, base64, utf16…)
  const one = (v: unknown): ((s: string) => boolean) => {
    if (v === null) return () => false;
    const raw = typeof v === 'string' ? v : String(v);
    if (has('re')) {
      // Drapeaux PCRE en tête (« (?i) », « (?s) », « (?im) »…) : convertis en options de l'expression JavaScript
      let src = raw, flags = `${has('i') ? 'i' : ''}${has('m') ? 'm' : ''}${has('s') ? 's' : ''}`;
      const lead = src.match(/^\(\?([a-zA-Z]+)\)/);
      if (lead) {
        const bad = [...lead[1]].filter((c) => !'ims'.includes(c));
        if (bad.length) throw new Unsupported(`drapeau d’expression régulière « ${bad.join('')} » sans équivalent JavaScript`);
        for (const c of lead[1]) if (!flags.includes(c)) flags += c;
        src = src.slice(lead[0].length);
      }
      let r: RegExp;
      try { r = new RegExp(src, flags + 'u'); } catch { try { r = new RegExp(src, flags); } catch (e: any) { throw new Unsupported(`expression régulière non reconnue par JavaScript : ${e.message}`); } }
      return (s) => r.test(s);
    }
    if (has('cidr')) { const f = cidr(raw); if (!f) throw new Unsupported(`réseau « ${raw} » invalide`); return f; }
    for (const op of ['gt', 'gte', 'lt', 'lte']) if (has(op)) { const n = Number(raw); if (!Number.isFinite(n)) throw new Unsupported(`valeur numérique attendue pour « ${op} » : ${raw}`); return (s) => { const x = Number(s); return Number.isFinite(x) && (op === 'gt' ? x > n : op === 'gte' ? x >= n : op === 'lt' ? x < n : x <= n); }; }
    let variants = [raw];
    // Valeurs encodées : comparées telles quelles (les jokers n'ont plus de sens dans du base64)
    const encoded = has('base64') || has('base64offset');
    // windash (comme pySigma) : « - » ou « / » en début de mot vaut l'un des cinq tirets ou barres, chaque position pour
    // elle-même ; sans encodage, une classe de caractères par position, sinon toutes les combinaisons (au plus 4 096)
    const dash = has('windash') && !encoded && !raw.includes(WINDASH_MARK);
    if (dash) variants = [raw.replace(WINDASH_AT, WINDASH_MARK)];
    else if (has('windash')) {
      const parts = raw.split(WINDASH_AT), n = parts.length - 1;
      if (5 ** n > 4096) throw new Unsupported(`windash : ${n} positions à développer, trop de variantes`);
      variants = parts.slice(1).reduce((acc, p) => acc.flatMap((a) => WINDASH.map((c) => a + c + p)), [parts[0]]);
    }
    const how = mods.find((m) => /^(utf16le|utf16be|utf16|wide)$/.test(m)) ?? 'utf8';
    if (has('base64offset')) variants = variants.flatMap((x) => b64offsets(enc(x, how)));
    else if (has('base64')) variants = variants.map((x) => b64(enc(x, how)));
    // Sans nom de champ, une valeur est un mot-clé : cherchée dans le texte (« contains » implicite)
    const mode = has('contains') ? 'contains' : has('startswith') ? 'startswith' : has('endswith') ? 'endswith' : field === '' ? 'contains' : 'eq';
    const res = variants.map((x) => wildcard(encoded ? x.replace(/[*?\\]/g, '\\$&') : x, has('cased') || encoded, mode, dash));
    return (s) => res.some((r) => r.test(s));
  };
  if (vals.length === 1 && vals[0] === null) return (e) => keys.some((k) => { const v = e.fields.get(k); return v === undefined || v.every((x) => x === ''); });
  const preds = vals.map(one);
  if (has('all')) return (e) => { const v = get(e) ?? []; return preds.every((p) => v.some(p)); };
  return (e) => { const v = get(e); return !!v && v.some((s) => preds.some((p) => p(s))); };
}
/** Sélection : correspondance (ET des champs), liste de correspondances (OU), liste de mots-clés (OU, texte entier). */
function selection(v: unknown, cx: Cx): (e: SigmaEvent) => boolean {
  if (Array.isArray(v)) {
    if (!v.length) throw new Unsupported('liste vide dans la détection');
    if (v.every(isMap)) { const l = v.map((x) => selection(x, cx)); return (e) => l.some((f) => f(e)); }
    if (v.some((x) => x !== null && typeof x === 'object')) throw new Unsupported('liste mêlant mots-clés et correspondances');
    const kws = v.map((x) => wildcard(String(x), false, 'contains'));
    return (e) => { const all = allText(e); return kws.some((r) => all.some((s) => r.test(s))); };
  }
  if (isMap(v)) {
    const entries = Object.entries(v);
    if (!entries.length) throw new Unsupported('sélection vide');
    const conds = entries.map(([k, x]) => fieldCond(k, x, cx)).filter((c): c is (e: SigmaEvent) => boolean => c !== null);
    if (!conds.length) throw new Unsupported('sélection entièrement retirée par le pipeline (« drop_detection_item »)');
    return (e) => conds.every((c) => c(e));
  }
  if (typeof v === 'string' || typeof v === 'number') { const r = wildcard(String(v), false, 'contains'); return (e) => allText(e).some((s) => r.test(s)); }
  throw new Unsupported('sélection vide ou de forme inconnue');
}
/** Condition : or < and < not, parenthèses, « 1 of x* », « all of x* », « them » (hors identifiants commençant par « _ »). */
function condition(src: string, sels: Map<string, (e: SigmaEvent) => boolean>): (e: SigmaEvent) => boolean {
  if (src.includes('|')) throw new Unsupported('agrégation dans la condition (« | count() … », Sigma 1) non prise en charge');
  const toks = src.match(/\(|\)|[^\s()]+/g) ?? [];
  let p = 0;
  const peek = () => toks[p]?.toLowerCase(), next = () => toks[p++];
  const pick = (pat: string) => {
    if (pat === 'them') return [...sels].filter(([k]) => !k.startsWith('_')).map(([, f]) => f);
    const r = wildcard(pat, true, 'eq'), l = [...sels].filter(([k]) => r.test(k)).map(([, f]) => f);
    if (!l.length) throw new Unsupported(`aucune sélection ne correspond à « ${pat} »`);
    return l;
  };
  const atom = (): (e: SigmaEvent) => boolean => {
    const t = peek();
    if (t === undefined) throw new Unsupported('condition incomplète');
    if (t === '(') { next(); const f = or(); if (next() !== ')') throw new Unsupported('parenthèse non fermée dans la condition'); return f; }
    if (t === 'not') { next(); const f = atom(); return (e) => !f(e); }
    if ((t === '1' || t === 'any' || t === 'all') && toks[p + 1]?.toLowerCase() === 'of') {
      next(); next();
      const target = next(); if (!target) throw new Unsupported('« of » sans cible');
      const l = pick(target);
      return t === 'all' ? (e) => l.every((f) => f(e)) : (e) => l.some((f) => f(e));
    }
    const id = next(), f = sels.get(id);
    if (!f) throw new Unsupported(`sélection « ${id} » absente de la détection`);
    return f;
  };
  const and = () => { let f = atom(); while (peek() === 'and') { next(); const g = atom(), h = f; f = (e) => h(e) && g(e); } return f; };
  const or = (): (e: SigmaEvent) => boolean => { let f = and(); while (peek() === 'or') { next(); const g = and(), h = f; f = (e) => h(e) || g(e); } return f; };
  const f = or();
  if (p < toks.length) throw new Unsupported(`texte inattendu dans la condition : « ${toks.slice(p).join(' ')} »`);
  return f;
}

// ───── Pipelines pySigma (sous-ensemble évalué ici ; le reste est dit) ─────
interface RuleMeta { logsource: SigmaRule['logsource']; tags: string[]; level: string; status?: string; id?: string; title: string; applied: Set<string> }
interface PipeItem { pipe: string; id?: string; type: string; t: Record<string, any>; when: ((m: RuleMeta) => boolean) | string; fieldOk: (name: string) => boolean; bad?: string }
export interface Pipeline { name: string; priority: number; file: string; items: PipeItem[]; notes: string[] }
/** Transformations évaluées ; celles qui ne font que mettre en forme des requêtes n'ont pas d'effet ici. */
const PIPE_DONE = new Set(['field_name_mapping', 'field_name_prefix_mapping', 'field_name_prefix', 'field_name_suffix', 'drop_detection_item', 'detection_item_failure', 'change_logsource', 'add_condition', 'rule_failure']);
const PIPE_NO_EFFECT = new Set(['set_state', 'add_field', 'remove_field', 'set_field', 'set_custom_attribute']);
const asList = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined || v === null ? [] : [String(v)]);
function ruleCond(c: unknown): ((m: RuleMeta) => boolean) | string {
  if (!isMap(c)) return 'condition de règle illisible';
  const lc = (v: unknown) => String(v ?? '').toLowerCase();
  switch (c.type) {
    case 'logsource': return (m) => (['category', 'product', 'service'] as const).every((k) => c[k] === undefined || lc(m.logsource[k]) === lc(c[k]));
    case 'tag': return (m) => m.tags.some((t) => lc(t) === lc(c.tag));
    case 'is_sigma_rule': return () => true;
    case 'is_sigma_correlation_rule': return () => false;
    case 'processing_item_applied': return (m) => m.applied.has(String(c.processing_item_id));
    case 'rule_attribute': {
      const op = String(c.op ?? 'eq'), attr = String(c.attribute ?? '');
      if (op !== 'eq' && op !== 'ne') return `condition « rule_attribute » avec l’opérateur « ${op} » non prise en charge`;
      return (m) => { const v = lc((m as any)[attr]); return op === 'eq' ? v === lc(c.value) : v !== lc(c.value); };
    }
    default: return `condition de règle « ${String(c.type)} » non prise en charge`;
  }
}
/** Expression booléenne sur des identifiants (« a and not (b or c) »). */
function boolExpr(src: string, look: (id: string) => ((m: RuleMeta) => boolean) | undefined): ((m: RuleMeta) => boolean) | string {
  const toks = src.match(/\(|\)|[^\s()]+/g) ?? [];
  let p = 0, err = '';
  const atom = (): (m: RuleMeta) => boolean => {
    const t = toks[p++];
    if (t === '(') { const f = or(); if (toks[p++] !== ')') err ||= 'parenthèse non fermée'; return f; }
    if (t?.toLowerCase() === 'not') { const f = atom(); return (m) => !f(m); }
    const f = t === undefined ? undefined : look(t);
    if (!f) { err ||= `identifiant « ${t ?? ''} » inconnu`; return () => false; }
    return f;
  };
  const and = () => { let f = atom(); while (toks[p]?.toLowerCase() === 'and') { p++; const g = atom(), h = f; f = (m) => h(m) && g(m); } return f; };
  const or = (): (m: RuleMeta) => boolean => { let f = and(); while (toks[p]?.toLowerCase() === 'or') { p++; const g = and(), h = f; f = (m) => h(m) || g(m); } return f; };
  const f = or();
  if (p < toks.length) err ||= `texte inattendu « ${toks.slice(p).join(' ')} »`;
  return err ? `rule_cond_expr : ${err}` : f;
}
function ruleConds(t: Record<string, any>): ((m: RuleMeta) => boolean) | string {
  const rc = t.rule_conditions;
  if (rc === undefined || rc === null) return () => true;
  if (Array.isArray(rc)) {
    const fs = rc.map(ruleCond), bad = fs.find((f): f is string => typeof f === 'string');
    if (bad) return bad;
    const l = fs as ((m: RuleMeta) => boolean)[], or = String(t.rule_cond_op ?? 'and').toLowerCase() === 'or', not = !!t.rule_cond_not;
    return (m) => { const r = or ? l.some((f) => f(m)) : l.every((f) => f(m)); return not ? !r : r; };
  }
  if (isMap(rc)) {
    const fs = new Map(Object.entries(rc).map(([k, c]) => [k, ruleCond(c)] as const));
    for (const f of fs.values()) if (typeof f === 'string') return f;
    const expr = typeof t.rule_cond_expr === 'string' ? t.rule_cond_expr : [...fs.keys()].join(' and ');
    return boolExpr(expr, (id) => fs.get(id) as ((m: RuleMeta) => boolean) | undefined);
  }
  return 'forme de « rule_conditions » inconnue';
}
function fieldConds(t: Record<string, any>): ((n: string) => boolean) | string {
  const l = t.field_name_conditions;
  if (l === undefined || l === null) return () => true;
  if (!Array.isArray(l)) return 'forme de « field_name_conditions » non prise en charge';
  const fs: ((n: string) => boolean)[] = [];
  for (const c of l) {
    if (!isMap(c)) return 'condition de champ illisible';
    const set = new Set(asList(c.fields).map(fieldKey));
    if (c.type === 'include_fields') fs.push((n) => set.has(fieldKey(n)));
    else if (c.type === 'exclude_fields') fs.push((n) => !set.has(fieldKey(n)));
    else return `condition de champ « ${String(c.type)} » non prise en charge`;
  }
  const or = String(t.field_name_cond_op ?? 'and').toLowerCase() === 'or', not = !!t.field_name_cond_not;
  return (n) => { const r = or ? fs.some((f) => f(n)) : fs.every((f) => f(n)); return not ? !r : r; };
}
/** Pipelines pySigma (YAML) → transformations, triées par priorité croissante comme pySigma. Erreur si illisible. */
export function compilePipelines(list: { text: string; file: string }[]): Pipeline[] {
  const out: Pipeline[] = [];
  for (const { text, file } of list) {
    let docs: unknown[];
    try { docs = parseYaml(text); } catch (e: any) { throw new Error(`pipeline ${file} : YAML illisible (${e.message})`); }
    const o = docs[0];
    if (!isMap(o) || !Array.isArray(o.transformations)) throw new Error(`pipeline ${file} : liste « transformations » attendue`);
    const name = String(o.name ?? file), notes: string[] = [];
    if (docs.length > 1) notes.push(`${docs.length - 1} document(s) YAML après le premier, non lus`);
    for (const k of ['postprocessing', 'finalizers']) if (o[k]) notes.push(`« ${k} » sans effet ici (mise en forme de requêtes pour un moteur de recherche)`);
    if (o.vars) notes.push('« vars » lues seulement par les transformations de valeurs, non prises en charge');
    const items = o.transformations.map((t: unknown, k: number): PipeItem => {
      if (!isMap(t)) return { pipe: name, type: '?', t: {}, when: () => true, fieldOk: () => false, bad: `transformation n° ${k + 1} illisible` };
      const type = String(t.type ?? ''), fc = fieldConds(t);
      let bad: string | undefined;
      if (!PIPE_DONE.has(type) && !PIPE_NO_EFFECT.has(type)) bad = `transformation « ${type || '(sans type)'} » non prise en charge`;
      else if (type === 'add_condition' && t.template) bad = 'add_condition avec gabarit (« template ») non pris en charge';
      else if (type === 'add_condition' && !isMap(t.conditions)) bad = 'add_condition sans « conditions »';
      else if (t.detection_item_conditions) bad = 'conditions sur les éléments de détection (« detection_item_conditions ») non prises en charge';
      else if (typeof fc === 'string') bad = fc;
      return { pipe: name, ...(t.id ? { id: String(t.id) } : {}), type, t, when: ruleConds(t), fieldOk: typeof fc === 'string' ? () => false : fc, ...(bad ? { bad } : {}) };
    });
    out.push({ name, priority: Number(o.priority ?? 0) || 0, file, items, notes });
  }
  return out.sort((a, b) => a.priority - b.priority);
}
interface Plan { route: (field: string, from: number) => string[] | null; extra: { from: number; conditions: Record<string, unknown>; negated: boolean }[]; failures: string[] }
/** Applique les pipelines à une règle, dans l'ordre : source modifiée, renommages, conditions ajoutées, refus. */
function plan(r: SigmaRule, pipes: Pipeline[]): Plan {
  const items = pipes.flatMap((p) => p.items), meta: RuleMeta = { logsource: { ...r.logsource }, tags: r.tags, level: r.level, status: r.status, id: r.id, title: r.title, applied: new Set() };
  const active: { i: number; it: PipeItem }[] = [], extra: Plan['extra'] = [], failures: string[] = [], used: string[] = [];
  items.forEach((it, i) => {
    if (typeof it.when === 'string') throw new Unsupported(`pipeline « ${it.pipe} » : ${it.when}`);
    if (!it.when(meta)) return;
    if (it.bad) throw new Unsupported(`pipeline « ${it.pipe} » : ${it.bad}`);
    if (it.type === 'change_logsource') { for (const k of ['category', 'product', 'service'] as const) if (it.t[k] !== undefined && it.t[k] !== null) meta.logsource[k] = String(it.t[k]); }
    else if (it.type === 'add_condition') extra.push({ from: i + 1, conditions: it.t.conditions, negated: !!it.t.negated });
    else if (it.type === 'rule_failure') failures.push(String(it.t.message ?? 'règle refusée par le pipeline'));
    else if (PIPE_DONE.has(it.type)) active.push({ i, it });
    if (it.id) meta.applied.add(it.id);
    used.push(it.id ?? it.type);
  });
  r.logsource = meta.logsource;
  if (used.length) r.piped = used;
  const lookup = (m: Record<string, unknown>, n: string): unknown => { if (Object.hasOwn(m, n)) return m[n]; const k = fieldKey(n); for (const [x, v] of Object.entries(m)) if (fieldKey(x) === k) return v; return undefined; };
  const route = (field: string, from: number): string[] | null => {
    let names = [field];
    for (const { i, it } of active) {
      if (i < from) continue;
      const t = it.t;
      if (it.type === 'field_name_mapping') names = names.flatMap((n) => { if (!it.fieldOk(n) || !isMap(t.mapping)) return [n]; const m = lookup(t.mapping, n); return m === undefined || m === null ? [n] : asList(m); });
      else if (it.type === 'field_name_prefix_mapping') names = names.map((n) => { if (!it.fieldOk(n) || !isMap(t.mapping)) return n; for (const [p, q] of Object.entries(t.mapping)) if (n.startsWith(p)) return String(q) + n.slice(p.length); return n; });
      else if (it.type === 'field_name_prefix') names = names.map((n) => (it.fieldOk(n) ? String(t.prefix ?? '') + n : n));
      else if (it.type === 'field_name_suffix') names = names.map((n) => (it.fieldOk(n) ? n + String(t.suffix ?? '') : n));
      else if (it.type === 'drop_detection_item') { if (names.some((n) => it.fieldOk(n))) return null; }
      else if (it.type === 'detection_item_failure') { if (names.some((n) => it.fieldOk(n))) failures.push(String(t.message ?? 'élément de détection refusé par le pipeline')); }
    }
    return names;
  };
  return { route, extra, failures };
}

// ───── Sources de journaux : catégories Sigma → événements, et alias des champs de Security 4688 ─────
const SYSMON = 'microsoft-windows-sysmon/operational';
const CATEGORY: Record<string, (ch: string, id: number) => boolean> = {
  process_creation: (ch, id) => (ch === SYSMON && id === 1) || (ch === 'security' && id === 4688), file_change: (ch, id) => ch === SYSMON && id === 2,
  network_connection: (ch, id) => ch === SYSMON && id === 3, process_termination: (ch, id) => (ch === SYSMON && id === 5) || (ch === 'security' && id === 4689),
  driver_load: (ch, id) => ch === SYSMON && id === 6, image_load: (ch, id) => ch === SYSMON && id === 7, create_remote_thread: (ch, id) => ch === SYSMON && id === 8,
  raw_access_thread: (ch, id) => ch === SYSMON && id === 9, process_access: (ch, id) => ch === SYSMON && id === 10, file_event: (ch, id) => ch === SYSMON && id === 11,
  registry_add: (ch, id) => ch === SYSMON && id === 12, registry_delete: (ch, id) => ch === SYSMON && id === 12, registry_set: (ch, id) => ch === SYSMON && id === 13,
  registry_rename: (ch, id) => ch === SYSMON && id === 14, registry_event: (ch, id) => ch === SYSMON && id >= 12 && id <= 14, create_stream_hash: (ch, id) => ch === SYSMON && id === 15,
  pipe_created: (ch, id) => ch === SYSMON && (id === 17 || id === 18), wmi_event: (ch, id) => ch === SYSMON && id >= 19 && id <= 21, dns_query: (ch, id) => ch === SYSMON && id === 22,
  file_delete: (ch, id) => ch === SYSMON && (id === 23 || id === 26), clipboard_capture: (ch, id) => ch === SYSMON && id === 24, process_tampering: (ch, id) => ch === SYSMON && id === 25,
  file_block_executable: (ch, id) => ch === SYSMON && id === 27, file_block_shredding: (ch, id) => ch === SYSMON && id === 28, file_executable_detected: (ch, id) => ch === SYSMON && id === 29,
  sysmon_status: (ch, id) => ch === SYSMON && (id === 4 || id === 16), sysmon_error: (ch, id) => ch === SYSMON && id === 255,
  ps_script: (ch, id) => ch === 'microsoft-windows-powershell/operational' && id === 4104, ps_module: (ch, id) => ch === 'microsoft-windows-powershell/operational' && id === 4103,
  ps_classic_start: (ch, id) => ch === 'windows powershell' && id === 400, ps_classic_provider_start: (ch, id) => ch === 'windows powershell' && id === 600,
};
const SERVICE: Record<string, string[]> = {
  security: ['security'], system: ['system'], application: ['application'], sysmon: [SYSMON], powershell: ['microsoft-windows-powershell/operational'],
  'powershell-classic': ['windows powershell'], taskscheduler: ['microsoft-windows-taskscheduler/operational'], windefend: ['microsoft-windows-windows defender/operational'],
  wmi: ['microsoft-windows-wmi-activity/operational'], 'dns-server': ['dns server'], 'bits-client': ['microsoft-windows-bits-client/operational'],
  'codeintegrity-operational': ['microsoft-windows-codeintegrity/operational'], 'firewall-as': ['microsoft-windows-windows firewall with advanced security/firewall'],
  'terminalservices-localsessionmanager': ['microsoft-windows-terminalservices-localsessionmanager/operational'], 'smbclient-security': ['microsoft-windows-smbclient/security'],
  'appxdeployment-server': ['microsoft-windows-appxdeploymentserver/operational'], 'ntlm': ['microsoft-windows-ntlm/operational'], 'applocker': ['microsoft-windows-applocker/exe and dll', 'microsoft-windows-applocker/msi and script', 'microsoft-windows-applocker/packaged app-deployment', 'microsoft-windows-applocker/packaged app-execution'],
  'driver-framework': ['microsoft-windows-driverframeworks-usermode/operational'], 'openssh': ['openssh/operational'], 'ldap': ['microsoft-windows-ldap-client/debug'],
  'printservice-admin': ['microsoft-windows-printservice/admin'], 'printservice-operational': ['microsoft-windows-printservice/operational'], 'msexchange-management': ['msexchange management'],
  'diagnosis-scripted': ['microsoft-windows-diagnosis-scripted/operational'], 'shell-core': ['microsoft-windows-shell-core/operational'], 'vhdmp': ['microsoft-windows-vhdmp-operational'],
};
/** Sysmon pour Linux (canal « Linux-Sysmon/Operational ») : catégories Sigma Linux → identifiants d'événements. */
const LINUX_CATEGORY: Record<string, (id: number) => boolean> = {
  process_creation: (id) => id === 1, network_connection: (id) => id === 3, process_termination: (id) => id === 5, raw_access_thread: (id) => id === 9, file_event: (id) => id === 11, file_delete: (id) => id === 23,
};
/** Security 4688 et 4689 nomment autrement les champs de la taxonomie Sigma (comme le font les « pipelines » de pySigma). */
const ALIAS_4688: Record<string, string> = { image: 'newprocessname', parentimage: 'parentprocessname', processid: 'newprocessid', parentprocessid: 'processid', user: 'subjectusername', logonid: 'subjectlogonid', integritylevel: 'mandatorylabel' };

export interface LogKind { kind: 'windows' | 'linux' | 'auditd' | 'kubernetes' | 'json' | 'kv' | 'webserver' | 'proxy' | 'text'; product?: string }
/** Produits reconnus ligne à ligne dans un journal texte (syslog Linux, Cisco IOS/NX-OS/ASA). */
const TEXT_PRODUCTS = new Set(['linux', 'cisco']);
/** Programmes syslog d'authentification (service Sigma « auth »). */
const AUTH_SERVICES = new Set(['auth', 'sshd', 'sudo']);
/** La règle vaut-elle pour ce journal ? (raison donnée sinon) */
function applicable(r: SigmaRule, log: LogKind): string | null {
  const ls = r.logsource, prod = ls.product?.toLowerCase(), cat = ls.category?.toLowerCase(), svc = ls.service?.toLowerCase();
  const what = cat ? `catégorie « ${cat} »` : svc ? `service « ${svc} »` : 'sans catégorie ni service';
  switch (log.kind) {
    case 'windows':
      if (prod && prod !== 'windows') return `produit « ${prod} »`;
      if (cat && !CATEGORY[cat] && !svc) return `catégorie « ${cat} » sans équivalent dans un journal Windows`;
      if (svc && !SERVICE[svc]) return `service « ${svc} » sans canal Windows associé`;
      return null;
    case 'linux': case 'text': {
      // Journal texte (syslog avec ou sans Sysmon pour Linux) : produit reconnu ligne à ligne, champs seulement dans les
      // événements Sysmon pour Linux ; les règles d'application (Java, Spring, Python…) valent pour toute ligne.
      if (prod === 'windows') return 'règle écrite pour Windows';
      if (svc === 'auditd') return 'règle écrite pour auditd (journal auditd attendu)';
      const sysmon = log.kind === 'linux' && prod === 'linux' && cat && LINUX_CATEGORY[cat];
      if (sysmon) return null;
      if (cat && cat !== 'application') return log.kind === 'linux' && prod === 'linux' ? `catégorie Linux « ${cat} » sans événement Sysmon pour Linux associé` : `${what} : événements structurés attendus, pas des lignes de texte`;
      if (r.fields.length) return 'la règle lit des champs nommés : les lignes de texte n’en ont pas';
      if (prod && cat !== 'application' && !TEXT_PRODUCTS.has(prod)) return `produit « ${prod} » : non reconnu dans les lignes de ce journal`;
      return null;
    }
    case 'auditd': return prod === 'linux' && svc === 'auditd' ? null : 'règle non écrite pour auditd';
    case 'kubernetes': return prod === 'kubernetes' || (svc === 'audit' && !prod) ? null : 'règle non écrite pour l’audit Kubernetes';
    case 'webserver': return cat === 'webserver' || svc === 'apache' || svc === 'nginx' ? null : 'règle non écrite pour un journal de serveur web';
    case 'proxy': return cat === 'proxy' ? null : 'règle non écrite pour un journal de proxy';
    default: // JSON, clé=valeur
      if (log.product) {
        if (prod === log.product) return null;
        if (log.product === 'zeek' && !prod && cat === 'dns') return null;
        return prod ? `produit « ${prod} »` : `règle sans produit (${what}), le journal est ${log.product}`;
      }
      if (r.piped?.length) return null; // le pipeline décrit lui-même comment lire ce journal
      if (prod === 'windows') return 'règle écrite pour Windows';
      if (svc === 'auditd') return 'règle écrite pour auditd';
      // Produit inconnu : une règle à mots-clés d'un produit précis ne vaut pas pour n'importe quel JSON ; une règle à
      // champs n'est évaluée que sur les événements qui portent au moins un de ses champs (voir runRules)
      if (prod && !r.fields.length) return `règle à mots-clés du produit « ${prod} » : ce journal n’est pas reconnu comme tel`;
      return null;
  }
}
const ALL = () => true;
/** Service Sigma d'un événement : égal, ou « syslog » (toute ligne syslog), ou « auth » (sshd, sudo, su, login…). */
const serviceOk = (want: string, got: string | undefined) => got !== undefined && (got === want || want === 'syslog' || (want === 'auth' && AUTH_SERVICES.has(got)));
/** Filtre préalable d'une règle : canal et identifiant d'événement (Windows, Sysmon pour Linux), produit et service de la
 *  ligne (texte), service (nuage, Zeek : strict, le service se lit dans « _path » ou se déduit des champs). */
function prefilter(r: SigmaRule, log: LogKind): (e: SigmaEvent) => boolean {
  const cat = r.logsource.category?.toLowerCase(), svc = r.logsource.service?.toLowerCase(), prod = r.logsource.product?.toLowerCase();
  const ch = (e: SigmaEvent) => (e.fields.get('channel')?.[0] ?? '').toLowerCase(), id = (e: SigmaEvent) => Number(e.fields.get('eventid')?.[0]);
  if (log.kind === 'windows') {
    const c = cat ? CATEGORY[cat] : undefined, s = svc ? SERVICE[svc] : undefined;
    if (!c && !s) return ALL;
    return (e) => { const x = ch(e); return (!s || s.includes(x)) && (!c || c(x, id(e))); };
  }
  if (log.kind === 'linux' || log.kind === 'text') {
    const c = log.kind === 'linux' && prod === 'linux' && cat ? LINUX_CATEGORY[cat] : undefined;
    if (c) return (e) => ch(e) === 'linux-sysmon/operational' && c(id(e));
    if (!prod || cat === 'application') return ALL;
    return (e) => e.product === prod && (!svc || prod === 'cisco' || serviceOk(svc, e.service));
  }
  if (log.kind === 'json' || log.kind === 'kv') {
    if (log.product === 'zeek') return !r.logsource.product && cat === 'dns' ? (e) => e.service === 'dns' : svc ? (e) => e.service === svc : ALL;
    return svc ? (e) => !e.service || e.service.toLowerCase() === svc : ALL;
  }
  return ALL;
}

/** Règles d'un texte YAML (un ou plusieurs documents), pipelines appliqués ; documents de corrélation ou « action » dits. */
export function compileRules(text: string, file: string, pipes: Pipeline[] = []): { rules: SigmaRule[]; skipped: { file: string; reason: string }[] } {
  const rules: SigmaRule[] = [], skipped: { file: string; reason: string }[] = [];
  let docs: unknown[];
  try { docs = parseYaml(text); } catch (e: any) { return { rules, skipped: [{ file, reason: `YAML illisible : ${e.message}` }] }; }
  for (const d of docs) {
    if (!isMap(d)) { skipped.push({ file, reason: 'document qui n’est pas une règle' }); continue; }
    const o = d;
    if (o.correlation) { skipped.push({ file, reason: `règle de corrélation « ${o.title ?? '?'} » (Sigma 2) non prise en charge` }); continue; }
    if (o.action) { skipped.push({ file, reason: `document « action: ${o.action} » (collections Sigma 1) non pris en charge` }); continue; }
    if (!isMap(o.detection)) { skipped.push({ file, reason: `« ${o.title ?? '?'} » : pas de détection` }); continue; }
    const r: SigmaRule = {
      title: String(o.title ?? '(sans titre)'), ...(o.id ? { id: String(o.id) } : {}), level: LEVELS.includes(String(o.level)) ? String(o.level) : 'informational',
      ...(o.status ? { status: String(o.status) } : {}), tags: Array.isArray(o.tags) ? o.tags.map(String) : [], ...(o.description ? { description: String(o.description).trim() } : {}),
      ...(Array.isArray(o.falsepositives) ? { falsepositives: o.falsepositives.map(String) } : {}),
      logsource: { ...(o.logsource?.product ? { product: String(o.logsource.product) } : {}), ...(o.logsource?.category ? { category: String(o.logsource.category) } : {}), ...(o.logsource?.service ? { service: String(o.logsource.service) } : {}) }, file, fields: [],
    };
    const cx: Cx = { route: (f) => [f], fields: new Set() };
    try {
      const p = pipes.length ? plan(r, pipes) : null;
      if (p) cx.route = (f) => p.route(f, 0);
      const det = o.detection as Record<string, unknown>, sels = new Map<string, (e: SigmaEvent) => boolean>();
      if (det.timeframe) throw new Unsupported('« timeframe » (fenêtre de temps, agrégation) non pris en charge');
      for (const [k, v] of Object.entries(det)) if (k !== 'condition' && k !== 'timeframe') sels.set(k, selection(v, cx));
      const conds = Array.isArray(det.condition) ? det.condition.map(String) : det.condition !== undefined ? [String(det.condition)] : [];
      if (!conds.length) throw new Unsupported('détection sans condition');
      const fs = conds.map((c) => condition(c, sels));
      let match = (e: SigmaEvent) => fs.some((f) => f(e));
      for (const x of p?.extra ?? []) {
        const s = selection(x.conditions, { route: (f) => p!.route(f, x.from), fields: cx.fields }), m0 = match;
        match = x.negated ? (e) => m0(e) && !s(e) : (e) => m0(e) && s(e);
      }
      if (p?.failures.length) throw new Unsupported(`pipeline : ${[...new Set(p.failures)].join(' ; ')}`);
      r.match = match;
    } catch (e: any) { r.unsupported = e instanceof Unsupported ? e.message : `règle illisible : ${e.message}`; }
    r.fields = [...cx.fields];
    rules.push(r);
  }
  return { rules, skipped };
}

export interface SigmaHit { rule: SigmaRule; events: SigmaEvent[]; count: number }
export interface SigmaRun {
  hits: SigmaHit[]; notApplicable: { rule: SigmaRule; reason: string }[]; unsupported: SigmaRule[]; scanned: number;
  /** Sources visées par des règles appliquées (catégorie, service) sans aucun événement dans le journal. */
  emptySources: { source: string; rules: number }[];
  /** Champs lus par des règles appliquées et absents de tous les événements de leur source : champ → nombre de règles. */
  missingFields: Record<string, number>;
  /** Journal JSON ou clé=valeur d'origine inconnue : règles dont aucun champ n'apparaît dans un seul événement (jamais
   *  évaluées), par produit. */
  noCommonField: Record<string, number>;
}
/** Applique les règles aux événements : correspondances, règles non applicables ou non prises en charge, sources et
 *  champs absents du journal (comptés et dits, pour qu'une règle jamais vraiment éprouvée ne passe pas pour « muette »).
 *  Sur un JSON ou un journal clé=valeur d'origine inconnue, une règle n'est évaluée que sur les événements qui portent au
 *  moins un des champs qu'elle lit : sans cela, une négation (« not selection ») d'une règle d'un autre produit
 *  correspondrait à tout. */
export function runRules(rules: SigmaRule[], events: Iterable<SigmaEvent>, log: LogKind, keep = 5): SigmaRun {
  const run = sigmaRunner(rules, log, keep);
  for (const e of events) run.feed(e);
  return run.done();
}
/** Même évaluation, événement par événement (« feed »), pour qu'un appelant puisse céder la main, montrer la progression
 *  ou s'arrêter ; « done » rend le bilan des événements reçus. */
export function sigmaRunner(rules: SigmaRule[], log: LogKind, keep = 5): { feed: (e: SigmaEvent) => void; done: () => SigmaRun } {
  interface Active { r: SigmaRule; hit: SigmaHit; keys: string[] | null; evaluated: number }
  interface Group { label: string; pre: (e: SigmaEvent) => boolean; rules: Active[]; events: number; seen: Set<string>; shapes: Set<string>; alias: boolean }
  const gate = (log.kind === 'json' || log.kind === 'kv') && !log.product;
  const groups = new Map<string, Group>(), notApplicable: SigmaRun['notApplicable'] = [], unsupported: SigmaRule[] = [];
  for (const r of rules) {
    if (r.unsupported) { unsupported.push(r); continue; }
    const why = applicable(r, log);
    if (why) { notApplicable.push({ rule: r, reason: why }); continue; }
    const ls = r.logsource, key = `${ls.product ?? ''}|${ls.category ?? ''}|${ls.service ?? ''}`.toLowerCase();
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { label: [ls.product, ls.category, ls.service && `service ${ls.service}`].filter(Boolean).join(' / ') || '(sans produit, catégorie ni service)', pre: prefilter(r, log), rules: [], events: 0, seen: new Set(), shapes: new Set(), alias: log.kind === 'windows' && /^process_(creation|termination)$/.test(ls.category ?? '') }));
    g.rules.push({ r, hit: { rule: r, events: [], count: 0 }, keys: gate && r.fields.length ? [...new Set(r.fields.map(fieldKey))] : null, evaluated: 0 });
  }
  const gl = [...groups.values()];
  let scanned = 0;
  const feed = (e0: SigmaEvent) => {
    scanned++;
    let fp: string | undefined;
    for (const g of gl) {
      if (!g.pre(e0)) continue;
      g.events++;
      let e = e0;
      // Security 4688/4689 : champs de la taxonomie Sigma rendus disponibles sous leurs noms Sigma
      if (g.alias && (e0.fields.get('channel')?.[0] ?? '').toLowerCase() === 'security') {
        const f = new Map(e0.fields);
        for (const [sigma, win] of Object.entries(ALIAS_4688)) if (!f.has(sigma) && f.has(win)) { f.set(sigma, f.get(win)!); g.seen.add(sigma); }
        e = { ...e0, fields: f };
      }
      fp ??= [...e0.fields.keys()].join('\0');
      if (!g.shapes.has(fp)) { if (g.shapes.size > 50_000) g.shapes.clear(); g.shapes.add(fp); for (const k of e0.fields.keys()) g.seen.add(k); }
      for (const a of g.rules) {
        if (a.keys && !a.keys.some((k) => e.fields.has(k))) continue;
        a.evaluated++;
        if (a.r.match!(e)) { a.hit.count++; if (a.hit.events.length < keep) a.hit.events.push(e0); }
      }
    }
  };
  const done = (): SigmaRun => {
    const missingFields: Record<string, number> = {}, emptySources: SigmaRun['emptySources'] = [], noCommonField: Record<string, number> = {};
    for (const g of gl) {
      if (!g.events) { emptySources.push({ source: g.label, rules: g.rules.length }); continue; }
      for (const a of g.rules) {
        if (a.keys && !a.evaluated) { const p = a.r.logsource.product ?? '(sans produit)'; noCommonField[p] = (noCommonField[p] ?? 0) + 1; continue; }
        for (const n of new Set(a.r.fields)) if (!g.seen.has(fieldKey(n))) missingFields[n] = (missingFields[n] ?? 0) + 1;
      }
    }
    const byCount = (o: Record<string, number>) => Object.fromEntries(Object.entries(o).sort((a, b) => b[1] - a[1]));
    return { hits: gl.flatMap((g) => g.rules.map((a) => a.hit)).filter((h) => h.count), notApplicable, unsupported, scanned, emptySources: emptySources.sort((a, b) => b.rules - a.rules), missingFields: byCount(missingFields), noCommonField: byCount(noCommonField) };
  };
  return { feed, done };
}
