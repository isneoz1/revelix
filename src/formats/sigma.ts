// Offline Sigma rule engine (Sigma 2.0 specification): selections, keyword lists (modifiers included,
// “'|all': […]”), field modifiers, conditions (and, or, not, parentheses, “1 of”, “all of”, “them”),
// log sources (Windows, Sysmon for Linux, auditd, Kubernetes, cloud logs, Zeek, web servers, proxies,
// text) and pySigma “pipelines” (field renaming, added conditions, source change). What is not
// supported (aggregations, correlations, “expand”, unknown modifiers or transformations) is counted and stated: a
// rule that cannot be evaluated is never presented as “no match”. The log readers are
// in sigmalogs.ts.
import { parseYaml } from './yaml.ts';
import { plural } from '../util/cut.ts';
import { timeboxed, TimeUp, untrustedRegexMs } from '../util/regexguard.ts';

/**
 * Fields of an event: case-insensitive keys (case-insensitive matching, like the usual Sigma engines), multiple
 *  values allowed; “names” keeps the original name of the displayed fields (hidden aliases are not listed).
 */
export type Fields = Map<string, string[]> & { names: Map<string, string> };
export const newFields = (): Fields => Object.assign(new Map<string, string[]>(), { names: new Map<string, string>() });
/** Matching key of a field name: no case and no spaces (Windows Defender “Source Name” = SourceName). */
export const fieldKey = (k: string) => k.toLowerCase().replace(/\s+/g, '');
export function addField(f: Fields, k: string, v: string): void { const key = fieldKey(k), l = f.get(key); if (l) l.push(v); else f.set(key, [v]); if (!f.names.has(key)) f.names.set(key, k); }
/**
 * Hidden alias (original JSON path, name from another schema): read by rules and pipelines, never displayed, and
 *  never added when a displayed field already has that name.
 */
export function addAlias(f: Fields, k: string, v: string): void { const key = fieldKey(k), l = f.get(key); if (!l) f.set(key, [v]); else if (!f.names.has(key)) l.push(v); }
/**
 * Event: fields, reference in the log, date, raw text (keywords), product and service when the line or
 *  the object reveals them (Sigma taxonomy: “cisco”, “linux” / “sshd”…, “zeek” / “dns”…).
 */
export interface SigmaEvent { fields: Map<string, string[]> & { names?: Map<string, string> }; ref: string; time?: string; text?: string[]; service?: string; product?: string }
/** Displayed fields of an event: original names, hidden aliases excluded, empty values omitted. */
/** Fields of an event shown as an example: first those the rule reads (`first`), then all the others. */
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
  /** Fields read by the rule (names after the pipeline); empty for a keyword-only rule. */
  fields: string[];
  /** Pipeline transformations applied to the rule (identifiers or types). */
  piped?: string[];
}
export const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'];
const isMap = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ───── Values and modifiers ─────
/** Comparator of a Sigma value (regular expression, or segment search without backtracking). */
interface Matcher { test(s: string): boolean }
const reCache = new Map<string, Matcher>();
/**
 * windash: hyphen, slash, en dash, em dash, horizontal bar; position = “-” or “/” preceded by a
 *  non-word character (or the start) and followed by a word character (pySigma's “\B[-/]\b”).
 */
const WINDASH = ['-', '/', '–', '—', '―'];
const WINDASH_AT = /(?<!\w)[-/](?=\w)/g;
/** Marker of a windash position in a value (private-use character, read as such only with “dash”). */
const WINDASH_MARK = String.fromCharCode(0xe000), WINDASH_CLASS = '[-/\\u2013\\u2014\\u2015]';
/**
 * Sigma value with wildcards (“*”, “?”, escaped with “\”) → comparator. Edge wildcards are redundant and
 *  removed (“*x*” in equality = contains x, “x*” = starts with x). Without an inner “*”: a regular expression without
 *  quantifier (fixed length, no backtracking to fear). With inner “*” and without “?”: search for the
 *  literal segments one after the other (first anchored at the start, last at the end depending on the mode), linear: an
 *  expression with quantifiers would, on long lines, backtrack enough for V8 to switch it for
 *  good to its slow linear engine (cached object: every following analysis slowed down). With inner “?” and “*”
 *  (rare): regular expression with lazy wildcards. “dash”: the windash markers of the value become a
 *  character class.
 */
function wildcard(v: string, cased: boolean, mode: 'eq' | 'contains' | 'startswith' | 'endswith', dash = false): Matcher {
  const key = `${cased ? 1 : 0}${dash ? 1 : 0}${mode}${v}`;
  let r = reCache.get(key);
  if (r) return r;
  const toks: string[] = []; // “*”, “?”, “~” (windash position) or a literal character preceded by “=”
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === '\\' && (v[i + 1] === '*' || v[i + 1] === '?' || v[i + 1] === '\\')) { toks.push('=' + v[++i]); continue; }
    toks.push(c === '*' || c === '?' ? c : dash && c === WINDASH_MARK ? '~' : '=' + c);
  }
  let m = mode;
  if (toks[0] === '*') { while (toks[0] === '*') toks.shift(); m = m === 'eq' ? 'endswith' : m === 'startswith' ? 'contains' : m; }
  if (toks.length && toks[toks.length - 1] === '*') { while (toks[toks.length - 1] === '*') toks.pop(); m = m === 'eq' ? 'startswith' : m === 'endswith' ? 'contains' : m; }
  // Escaped literals, “*” and “?” included (coming from “\*” and “\?”); “-” and “/” are not special outside a
  // class (and escaping them is forbidden in Unicode mode)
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
/**
 * Literal segments separated by “*” (each of fixed length: one character per element) searched in order, as
 *  early as possible: first anchored at the start (equality, “starts with”), last at the end (equality, “ends with”), the others
 *  in between without overlap. As early as possible is enough: at fixed length, the first occurrence is also the one that
 *  ends earliest, and therefore leaves the most room for the following ones.
 */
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
/** base64offset (like pySigma): three offsets, partial characters removed at the start and at the end. */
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
/** All the text of an event (keywords): raw lines if any, otherwise all field values. */
const allText = (e: SigmaEvent): string[] => e.text ?? [...e.fields.values()].flat();
/** Compilation context of a rule: field renaming (pipeline) and fields read. */
interface Cx { route: (field: string) => string[] | null; fields: Set<string> }
/** Condition on a field: “Field|mod|mod: value(s)” → predicate on the event; null if the pipeline removes the item. */
function fieldCond(key: string, value: unknown, cx: Cx): ((e: SigmaEvent) => boolean) | null {
  const [field, ...mods] = key.split('|');
  for (const m of mods) if (!KNOWN_MODS.has(m)) throw new Unsupported(m === 'expand' ? '“expand” modifier (values to substitute) not supported' : `unknown modifier “${m}”`);
  const has = (m: string) => mods.includes(m);
  const vals = Array.isArray(value) ? value : [value];
  let get: (e: SigmaEvent) => string[] | undefined, keys: string[] = [];
  if (field === '') {
    // Keywords with modifiers (“'|all': [a, b]”, “'|re': …”): searched in the whole event
    if (has('exists') || has('fieldref')) throw new Unsupported(`“${has('exists') ? 'exists' : 'fieldref'}” modifier without a field name`);
    if (vals.some((v) => v === null)) throw new Unsupported('null keyword');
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
  // Each original value → a predicate on a field value (variants: windash, base64, utf16…)
  const one = (v: unknown): ((s: string) => boolean) => {
    if (v === null) return () => false;
    const raw = typeof v === 'string' ? v : String(v);
    if (has('re')) {
      // Leading PCRE flags (“(?i)”, “(?s)”, “(?im)”…): converted into JavaScript expression flags
      let src = raw, flags = `${has('i') ? 'i' : ''}${has('m') ? 'm' : ''}${has('s') ? 's' : ''}`;
      const lead = src.match(/^\(\?([a-zA-Z]+)\)/);
      if (lead) {
        const bad = [...lead[1]].filter((c) => !'ims'.includes(c));
        if (bad.length) throw new Unsupported(`regular expression flag “${bad.join('')}” without a JavaScript equivalent`);
        for (const c of lead[1]) if (!flags.includes(c)) flags += c;
        src = src.slice(lead[0].length);
      }
      let r: RegExp;
      try { r = new RegExp(src, flags + 'u'); } catch { try { r = new RegExp(src, flags); } catch (e: any) { throw new Unsupported(`regular expression not recognized by JavaScript: ${e.message}`); } }
      return (s) => r.test(s);
    }
    if (has('cidr')) { const f = cidr(raw); if (!f) throw new Unsupported(`invalid network “${raw}”`); return f; }
    for (const op of ['gt', 'gte', 'lt', 'lte']) if (has(op)) { const n = Number(raw); if (!Number.isFinite(n)) throw new Unsupported(`numeric value expected for “${op}”: ${raw}`); return (s) => { const x = Number(s); return Number.isFinite(x) && (op === 'gt' ? x > n : op === 'gte' ? x >= n : op === 'lt' ? x < n : x <= n); }; }
    let variants = [raw];
    // Encoded values: compared as is (wildcards no longer make sense in base64)
    const encoded = has('base64') || has('base64offset');
    // windash (like pySigma): “-” or “/” at the start of a word stands for any of the five dashes or slashes, each position for
    // itself; without encoding, one character class per position, otherwise all combinations (at most 4,096)
    const dash = has('windash') && !encoded && !raw.includes(WINDASH_MARK);
    if (dash) variants = [raw.replace(WINDASH_AT, WINDASH_MARK)];
    else if (has('windash')) {
      const parts = raw.split(WINDASH_AT), n = parts.length - 1;
      if (5 ** n > 4096) throw new Unsupported(`windash: ${n} positions to expand, too many variants`);
      variants = parts.slice(1).reduce((acc, p) => acc.flatMap((a) => WINDASH.map((c) => a + c + p)), [parts[0]]);
    }
    const how = mods.find((m) => /^(utf16le|utf16be|utf16|wide)$/.test(m)) ?? 'utf8';
    if (has('base64offset')) variants = variants.flatMap((x) => b64offsets(enc(x, how)));
    else if (has('base64')) variants = variants.map((x) => b64(enc(x, how)));
    // Without a field name, a value is a keyword: searched in the text (implicit “contains”)
    const mode = has('contains') ? 'contains' : has('startswith') ? 'startswith' : has('endswith') ? 'endswith' : field === '' ? 'contains' : 'eq';
    const res = variants.map((x) => wildcard(encoded ? x.replace(/[*?\\]/g, '\\$&') : x, has('cased') || encoded, mode, dash));
    return (s) => res.some((r) => r.test(s));
  };
  if (vals.length === 1 && vals[0] === null) return (e) => keys.some((k) => { const v = e.fields.get(k); return v === undefined || v.every((x) => x === ''); });
  const preds = vals.map(one);
  if (has('all')) return (e) => { const v = get(e) ?? []; return preds.every((p) => v.some(p)); };
  return (e) => { const v = get(e); return !!v && v.some((s) => preds.some((p) => p(s))); };
}
/** Selection: map (AND of the fields), list of maps (OR), list of keywords (OR, whole text). */
function selection(v: unknown, cx: Cx): (e: SigmaEvent) => boolean {
  if (Array.isArray(v)) {
    if (!v.length) throw new Unsupported('empty list in the detection');
    if (v.every(isMap)) { const l = v.map((x) => selection(x, cx)); return (e) => l.some((f) => f(e)); }
    if (v.some((x) => x !== null && typeof x === 'object')) throw new Unsupported('list mixing keywords and maps');
    const kws = v.map((x) => wildcard(String(x), false, 'contains'));
    return (e) => { const all = allText(e); return kws.some((r) => all.some((s) => r.test(s))); };
  }
  if (isMap(v)) {
    const entries = Object.entries(v);
    if (!entries.length) throw new Unsupported('empty selection');
    const conds = entries.map(([k, x]) => fieldCond(k, x, cx)).filter((c): c is (e: SigmaEvent) => boolean => c !== null);
    if (!conds.length) throw new Unsupported('selection fully removed by the pipeline (“drop_detection_item”)');
    return (e) => conds.every((c) => c(e));
  }
  if (typeof v === 'string' || typeof v === 'number') { const r = wildcard(String(v), false, 'contains'); return (e) => allText(e).some((s) => r.test(s)); }
  throw new Unsupported('empty selection or of unknown shape');
}
/** Condition: or < and < not, parentheses, “1 of x*”, “all of x*”, “them” (excluding identifiers starting with “_”). */
function condition(src: string, sels: Map<string, (e: SigmaEvent) => boolean>): (e: SigmaEvent) => boolean {
  if (src.includes('|')) throw new Unsupported('aggregation in the condition (“| count() …”, Sigma 1) not supported');
  const toks = src.match(/\(|\)|[^\s()]+/g) ?? [];
  let p = 0;
  const peek = () => toks[p]?.toLowerCase(), next = () => toks[p++];
  const pick = (pat: string) => {
    if (pat === 'them') return [...sels].filter(([k]) => !k.startsWith('_')).map(([, f]) => f);
    const r = wildcard(pat, true, 'eq'), l = [...sels].filter(([k]) => r.test(k)).map(([, f]) => f);
    if (!l.length) throw new Unsupported(`no selection matches “${pat}”`);
    return l;
  };
  const atom = (): (e: SigmaEvent) => boolean => {
    const t = peek();
    if (t === undefined) throw new Unsupported('incomplete condition');
    if (t === '(') { next(); const f = or(); if (next() !== ')') throw new Unsupported('unclosed parenthesis in the condition'); return f; }
    if (t === 'not') { next(); const f = atom(); return (e) => !f(e); }
    if ((t === '1' || t === 'any' || t === 'all') && toks[p + 1]?.toLowerCase() === 'of') {
      next(); next();
      const target = next(); if (!target) throw new Unsupported('“of” without a target');
      const l = pick(target);
      return t === 'all' ? (e) => l.every((f) => f(e)) : (e) => l.some((f) => f(e));
    }
    const id = next(), f = sels.get(id);
    if (!f) throw new Unsupported(`selection “${id}” missing from the detection`);
    return f;
  };
  const and = () => { let f = atom(); while (peek() === 'and') { next(); const g = atom(), h = f; f = (e) => h(e) && g(e); } return f; };
  const or = (): (e: SigmaEvent) => boolean => { let f = and(); while (peek() === 'or') { next(); const g = and(), h = f; f = (e) => h(e) || g(e); } return f; };
  const f = or();
  if (p < toks.length) throw new Unsupported(`unexpected text in the condition: “${toks.slice(p).join(' ')}”`);
  return f;
}

// ───── pySigma pipelines (subset evaluated here; the rest is stated) ─────
interface RuleMeta { logsource: SigmaRule['logsource']; tags: string[]; level: string; status?: string; id?: string; title: string; applied: Set<string> }
interface PipeItem { pipe: string; id?: string; type: string; t: Record<string, any>; when: ((m: RuleMeta) => boolean) | string; fieldOk: (name: string) => boolean; bad?: string }
export interface Pipeline { name: string; priority: number; file: string; items: PipeItem[]; notes: string[] }
/** Evaluated transformations; those that only format queries have no effect here. */
const PIPE_DONE = new Set(['field_name_mapping', 'field_name_prefix_mapping', 'field_name_prefix', 'field_name_suffix', 'drop_detection_item', 'detection_item_failure', 'change_logsource', 'add_condition', 'rule_failure']);
const PIPE_NO_EFFECT = new Set(['set_state', 'add_field', 'remove_field', 'set_field', 'set_custom_attribute']);
const asList = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined || v === null ? [] : [String(v)]);
function ruleCond(c: unknown): ((m: RuleMeta) => boolean) | string {
  if (!isMap(c)) return 'unreadable rule condition';
  const lc = (v: unknown) => String(v ?? '').toLowerCase();
  switch (c.type) {
    case 'logsource': return (m) => (['category', 'product', 'service'] as const).every((k) => c[k] === undefined || lc(m.logsource[k]) === lc(c[k]));
    case 'tag': return (m) => m.tags.some((t) => lc(t) === lc(c.tag));
    case 'is_sigma_rule': return () => true;
    case 'is_sigma_correlation_rule': return () => false;
    case 'processing_item_applied': return (m) => m.applied.has(String(c.processing_item_id));
    case 'rule_attribute': {
      const op = String(c.op ?? 'eq'), attr = String(c.attribute ?? '');
      if (op !== 'eq' && op !== 'ne') return `“rule_attribute” condition with the operator “${op}” not supported`;
      return (m) => { const v = lc((m as any)[attr]); return op === 'eq' ? v === lc(c.value) : v !== lc(c.value); };
    }
    default: return `rule condition “${String(c.type)}” not supported`;
  }
}
/** Boolean expression over identifiers (“a and not (b or c)”). */
function boolExpr(src: string, look: (id: string) => ((m: RuleMeta) => boolean) | undefined): ((m: RuleMeta) => boolean) | string {
  const toks = src.match(/\(|\)|[^\s()]+/g) ?? [];
  let p = 0, err = '';
  const atom = (): (m: RuleMeta) => boolean => {
    const t = toks[p++];
    if (t === '(') { const f = or(); if (toks[p++] !== ')') err ||= 'unclosed parenthesis'; return f; }
    if (t?.toLowerCase() === 'not') { const f = atom(); return (m) => !f(m); }
    const f = t === undefined ? undefined : look(t);
    if (!f) { err ||= `unknown identifier “${t ?? ''}”`; return () => false; }
    return f;
  };
  const and = () => { let f = atom(); while (toks[p]?.toLowerCase() === 'and') { p++; const g = atom(), h = f; f = (m) => h(m) && g(m); } return f; };
  const or = (): (m: RuleMeta) => boolean => { let f = and(); while (toks[p]?.toLowerCase() === 'or') { p++; const g = and(), h = f; f = (m) => h(m) || g(m); } return f; };
  const f = or();
  if (p < toks.length) err ||= `unexpected text “${toks.slice(p).join(' ')}”`;
  return err ? `rule_cond_expr: ${err}` : f;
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
  return 'unknown “rule_conditions” shape';
}
function fieldConds(t: Record<string, any>): ((n: string) => boolean) | string {
  const l = t.field_name_conditions;
  if (l === undefined || l === null) return () => true;
  if (!Array.isArray(l)) return '“field_name_conditions” shape not supported';
  const fs: ((n: string) => boolean)[] = [];
  for (const c of l) {
    if (!isMap(c)) return 'unreadable field condition';
    const set = new Set(asList(c.fields).map(fieldKey));
    if (c.type === 'include_fields') fs.push((n) => set.has(fieldKey(n)));
    else if (c.type === 'exclude_fields') fs.push((n) => !set.has(fieldKey(n)));
    else return `field condition “${String(c.type)}” not supported`;
  }
  const or = String(t.field_name_cond_op ?? 'and').toLowerCase() === 'or', not = !!t.field_name_cond_not;
  return (n) => { const r = or ? fs.some((f) => f(n)) : fs.every((f) => f(n)); return not ? !r : r; };
}
/** pySigma pipelines (YAML) → transformations, sorted by increasing priority like pySigma. Error if unreadable. */
export function compilePipelines(list: { text: string; file: string }[]): Pipeline[] {
  const out: Pipeline[] = [];
  for (const { text, file } of list) {
    let docs: unknown[];
    try { docs = parseYaml(text); } catch (e: any) { throw new Error(`pipeline ${file}: unreadable YAML (${e.message})`); }
    const o = docs[0];
    if (!isMap(o) || !Array.isArray(o.transformations)) throw new Error(`pipeline ${file}: “transformations” list expected`);
    const name = String(o.name ?? file), notes: string[] = [];
    if (docs.length > 1) notes.push(`${plural(docs.length - 1, 'YAML document')} after the first one, not read`);
    for (const k of ['postprocessing', 'finalizers']) if (o[k]) notes.push(`“${k}” has no effect here (query formatting for a search engine)`);
    if (o.vars) notes.push('“vars” read only by value transformations, which are not supported');
    const items = o.transformations.map((t: unknown, k: number): PipeItem => {
      if (!isMap(t)) return { pipe: name, type: '?', t: {}, when: () => true, fieldOk: () => false, bad: `transformation #${k + 1} unreadable` };
      const type = String(t.type ?? ''), fc = fieldConds(t);
      let bad: string | undefined;
      if (!PIPE_DONE.has(type) && !PIPE_NO_EFFECT.has(type)) bad = `transformation “${type || '(no type)'}” not supported`;
      else if (type === 'add_condition' && t.template) bad = 'add_condition with a template (“template”) not supported';
      else if (type === 'add_condition' && !isMap(t.conditions)) bad = 'add_condition without “conditions”';
      else if (t.detection_item_conditions) bad = 'conditions on detection items (“detection_item_conditions”) not supported';
      else if (typeof fc === 'string') bad = fc;
      return { pipe: name, ...(t.id ? { id: String(t.id) } : {}), type, t, when: ruleConds(t), fieldOk: typeof fc === 'string' ? () => false : fc, ...(bad ? { bad } : {}) };
    });
    out.push({ name, priority: Number(o.priority ?? 0) || 0, file, items, notes });
  }
  return out.sort((a, b) => a.priority - b.priority);
}
interface Plan { route: (field: string, from: number) => string[] | null; extra: { from: number; conditions: Record<string, unknown>; negated: boolean }[]; failures: string[] }
/** Applies the pipelines to a rule, in order: modified source, renamings, added conditions, refusals. */
function plan(r: SigmaRule, pipes: Pipeline[]): Plan {
  const items = pipes.flatMap((p) => p.items), meta: RuleMeta = { logsource: { ...r.logsource }, tags: r.tags, level: r.level, status: r.status, id: r.id, title: r.title, applied: new Set() };
  const active: { i: number; it: PipeItem }[] = [], extra: Plan['extra'] = [], failures: string[] = [], used: string[] = [];
  items.forEach((it, i) => {
    if (typeof it.when === 'string') throw new Unsupported(`pipeline “${it.pipe}”: ${it.when}`);
    if (!it.when(meta)) return;
    if (it.bad) throw new Unsupported(`pipeline “${it.pipe}”: ${it.bad}`);
    if (it.type === 'change_logsource') { for (const k of ['category', 'product', 'service'] as const) if (it.t[k] !== undefined && it.t[k] !== null) meta.logsource[k] = String(it.t[k]); }
    else if (it.type === 'add_condition') extra.push({ from: i + 1, conditions: it.t.conditions, negated: !!it.t.negated });
    else if (it.type === 'rule_failure') failures.push(String(it.t.message ?? 'rule refused by the pipeline'));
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
      else if (it.type === 'detection_item_failure') { if (names.some((n) => it.fieldOk(n))) failures.push(String(t.message ?? 'detection item refused by the pipeline')); }
    }
    return names;
  };
  return { route, extra, failures };
}

// ───── Log sources: Sigma categories → events, and Security 4688 field aliases ─────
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
/** Sysmon for Linux (channel “Linux-Sysmon/Operational”): Sigma Linux categories → event IDs. */
const LINUX_CATEGORY: Record<string, (id: number) => boolean> = {
  process_creation: (id) => id === 1, network_connection: (id) => id === 3, process_termination: (id) => id === 5, raw_access_thread: (id) => id === 9, file_event: (id) => id === 11, file_delete: (id) => id === 23,
};
/** Security 4688 and 4689 name the Sigma taxonomy fields differently (as pySigma “pipelines” do). */
const ALIAS_4688: Record<string, string> = { image: 'newprocessname', parentimage: 'parentprocessname', processid: 'newprocessid', parentprocessid: 'processid', user: 'subjectusername', logonid: 'subjectlogonid', integritylevel: 'mandatorylabel' };

export interface LogKind { kind: 'windows' | 'linux' | 'auditd' | 'kubernetes' | 'json' | 'kv' | 'webserver' | 'proxy' | 'text'; product?: string }
/** Products recognized line by line in a text log (Linux syslog, Cisco IOS/NX-OS/ASA). */
const TEXT_PRODUCTS = new Set(['linux', 'cisco']);
/** Authentication syslog programs (Sigma “auth” service). */
const AUTH_SERVICES = new Set(['auth', 'sshd', 'sudo']);
/** Does the rule apply to this log? (reason given otherwise) */
function applicable(r: SigmaRule, log: LogKind): string | null {
  const ls = r.logsource, prod = ls.product?.toLowerCase(), cat = ls.category?.toLowerCase(), svc = ls.service?.toLowerCase();
  const what = cat ? `category “${cat}”` : svc ? `service “${svc}”` : 'no category or service';
  switch (log.kind) {
    case 'windows':
      if (prod && prod !== 'windows') return `product “${prod}”`;
      if (cat && !CATEGORY[cat] && !svc) return `category “${cat}” without an equivalent in a Windows log`;
      if (svc && !SERVICE[svc]) return `service “${svc}” without an associated Windows channel`;
      return null;
    case 'linux': case 'text': {
      // Text log (syslog with or without Sysmon for Linux): product recognized line by line, fields only in the
      // Sysmon for Linux events; application rules (Java, Spring, Python…) apply to any line.
      if (prod === 'windows') return 'rule written for Windows';
      if (svc === 'auditd') return 'rule written for auditd (auditd log expected)';
      const sysmon = log.kind === 'linux' && prod === 'linux' && cat && LINUX_CATEGORY[cat];
      if (sysmon) return null;
      if (cat && cat !== 'application') return log.kind === 'linux' && prod === 'linux' ? `Linux category “${cat}” without an associated Sysmon for Linux event` : `${what}: structured events expected, not text lines`;
      if (r.fields.length) return 'the rule reads named fields: text lines have none';
      if (prod && cat !== 'application' && !TEXT_PRODUCTS.has(prod)) return `product “${prod}”: not recognized in the lines of this log`;
      return null;
    }
    case 'auditd': return prod === 'linux' && svc === 'auditd' ? null : 'rule not written for auditd';
    case 'kubernetes': return prod === 'kubernetes' || (svc === 'audit' && !prod) ? null : 'rule not written for Kubernetes audit';
    case 'webserver': return cat === 'webserver' || svc === 'apache' || svc === 'nginx' ? null : 'rule not written for a web server log';
    case 'proxy': return cat === 'proxy' ? null : 'rule not written for a proxy log';
    default: // JSON, key=value
      if (log.product) {
        if (prod === log.product) return null;
        if (log.product === 'zeek' && !prod && cat === 'dns') return null;
        return prod ? `product “${prod}”` : `rule without a product (${what}), the log is ${log.product}`;
      }
      if (r.piped?.length) return null; // the pipeline itself describes how to read this log
      if (prod === 'windows') return 'rule written for Windows';
      if (svc === 'auditd') return 'rule written for auditd';
      // Unknown product: a keyword rule for a specific product does not apply to any JSON; a field
      // rule is evaluated only on the events that carry at least one of its fields (see runRules)
      if (prod && !r.fields.length) return `keyword rule for the product “${prod}”: this log is not recognized as such`;
      return null;
  }
}
const ALL = () => true;
/** Sigma service of an event: equal, or “syslog” (any syslog line), or “auth” (sshd, sudo, su, login…). */
const serviceOk = (want: string, got: string | undefined) => got !== undefined && (got === want || want === 'syslog' || (want === 'auth' && AUTH_SERVICES.has(got)));
/**
 * Prefilter of a rule: channel and event ID (Windows, Sysmon for Linux), product and service of the
 *  line (text), service (cloud, Zeek: strict, the service is read in “_path” or inferred from the fields).
 */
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

/** Rules of a YAML text (one or more documents), pipelines applied; correlation or “action” documents stated. */
export function compileRules(text: string, file: string, pipes: Pipeline[] = []): { rules: SigmaRule[]; skipped: { file: string; reason: string }[] } {
  const rules: SigmaRule[] = [], skipped: { file: string; reason: string }[] = [];
  let docs: unknown[];
  try { docs = parseYaml(text); } catch (e: any) { return { rules, skipped: [{ file, reason: `unreadable YAML: ${e.message}` }] }; }
  for (const d of docs) {
    if (!isMap(d)) { skipped.push({ file, reason: 'document that is not a rule' }); continue; }
    const o = d;
    if (o.correlation) { skipped.push({ file, reason: `correlation rule “${o.title ?? '?'}” (Sigma 2) not supported` }); continue; }
    if (o.action) { skipped.push({ file, reason: `“action: ${o.action}” document (Sigma 1 collections) not supported` }); continue; }
    if (!isMap(o.detection)) { skipped.push({ file, reason: `“${o.title ?? '?'}”: no detection` }); continue; }
    const r: SigmaRule = {
      title: String(o.title ?? '(untitled)'), ...(o.id ? { id: String(o.id) } : {}), level: LEVELS.includes(String(o.level)) ? String(o.level) : 'informational',
      ...(o.status ? { status: String(o.status) } : {}), tags: Array.isArray(o.tags) ? o.tags.map(String) : [], ...(o.description ? { description: String(o.description).trim() } : {}),
      ...(Array.isArray(o.falsepositives) ? { falsepositives: o.falsepositives.map(String) } : {}),
      logsource: { ...(o.logsource?.product ? { product: String(o.logsource.product) } : {}), ...(o.logsource?.category ? { category: String(o.logsource.category) } : {}), ...(o.logsource?.service ? { service: String(o.logsource.service) } : {}) }, file, fields: [],
    };
    const cx: Cx = { route: (f) => [f], fields: new Set() };
    try {
      const p = pipes.length ? plan(r, pipes) : null;
      if (p) cx.route = (f) => p.route(f, 0);
      const det = o.detection as Record<string, unknown>, sels = new Map<string, (e: SigmaEvent) => boolean>();
      if (det.timeframe) throw new Unsupported('“timeframe” (time window, aggregation) not supported');
      for (const [k, v] of Object.entries(det)) if (k !== 'condition' && k !== 'timeframe') sels.set(k, selection(v, cx));
      const conds = Array.isArray(det.condition) ? det.condition.map(String) : det.condition !== undefined ? [String(det.condition)] : [];
      if (!conds.length) throw new Unsupported('detection without a condition');
      const fs = conds.map((c) => condition(c, sels));
      let match = (e: SigmaEvent) => fs.some((f) => f(e));
      for (const x of p?.extra ?? []) {
        const s = selection(x.conditions, { route: (f) => p!.route(f, x.from), fields: cx.fields }), m0 = match;
        match = x.negated ? (e) => m0(e) && !s(e) : (e) => m0(e) && s(e);
      }
      if (p?.failures.length) throw new Unsupported(`pipeline: ${[...new Set(p.failures)].join('; ')}`);
      r.match = match;
    } catch (e: any) { r.unsupported = e instanceof Unsupported ? e.message : `unreadable rule: ${e.message}`; }
    r.fields = [...cx.fields];
    rules.push(r);
  }
  return { rules, skipped };
}

export interface SigmaHit { rule: SigmaRule; events: SigmaEvent[]; count: number }
export interface SigmaRun {
  hits: SigmaHit[]; notApplicable: { rule: SigmaRule; reason: string }[]; unsupported: SigmaRule[]; scanned: number;
  /** Sources targeted by applied rules (category, service) without any event in the log. */
  emptySources: { source: string; rules: number }[];
  /** Fields read by applied rules and missing from all events of their source: field → number of rules. */
  missingFields: Record<string, number>;
  /**
   * JSON or key=value log of unknown origin: rules none of whose fields appear in a single event (never
   *  evaluated), by product.
   */
  noCommonField: Record<string, number>;
  /**
   * Rules whose evaluation of an event ran past `budgetMs` (a regular expression of the rule backtracking without end
   * on a long field): each such event counted as not matching; after SIGMA_MAX_STOPS, the rule is no longer evaluated
   * on the rest of the log (`unevaluated` events).
   */
  stopped: { rule: SigmaRule; stops: number; unevaluated: number; first: string }[];
  /** Time one evaluation of a rule on one event could take (the regex_ms setting), in milliseconds. */
  budgetMs: number;
}
/** Stops after which a rule is no longer evaluated on the rest of a log. */
export const SIGMA_MAX_STOPS = 3;
/**
 * Applies the rules to the events: matches, rules not applicable or not supported, sources and
 *  fields missing from the log (counted and stated, so that a rule never really put to the test does not pass for “silent”).
 *  On a JSON or key=value log of unknown origin, a rule is evaluated only on the events that carry at
 *  least one of the fields it reads: otherwise, a negation (“not selection”) of a rule for another product
 *  would match everything.
 */
export function runRules(rules: SigmaRule[], events: Iterable<SigmaEvent>, log: LogKind, keep = 5): SigmaRun {
  const run = sigmaRunner(rules, log, keep);
  for (const e of events) run.feed(e);
  return run.done();
}
/**
 * Same evaluation, event by event (“feed”), so that a caller can yield, show progress
 *  or stop; “done” returns the summary of the events received.
 */
export function sigmaRunner(rules: SigmaRule[], log: LogKind, keep = 5): { feed: (e: SigmaEvent) => void; done: () => SigmaRun } {
  interface Active { r: SigmaRule; hit: SigmaHit; keys: string[] | null; evaluated: number; stops: number; unevaluated: number; first: string }
  interface Group { label: string; pre: (e: SigmaEvent) => boolean; rules: Active[]; events: number; seen: Set<string>; shapes: Set<string>; alias: boolean }
  const gate = (log.kind === 'json' || log.kind === 'kv') && !log.product;
  const groups = new Map<string, Group>(), notApplicable: SigmaRun['notApplicable'] = [], unsupported: SigmaRule[] = [];
  for (const r of rules) {
    if (r.unsupported) { unsupported.push(r); continue; }
    const why = applicable(r, log);
    if (why) { notApplicable.push({ rule: r, reason: why }); continue; }
    const ls = r.logsource, key = `${ls.product ?? ''}|${ls.category ?? ''}|${ls.service ?? ''}`.toLowerCase();
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { label: [ls.product, ls.category, ls.service && `service ${ls.service}`].filter(Boolean).join(' / ') || '(no product, category or service)', pre: prefilter(r, log), rules: [], events: 0, seen: new Set(), shapes: new Set(), alias: log.kind === 'windows' && /^process_(creation|termination)$/.test(ls.category ?? '') }));
    g.rules.push({ r, hit: { rule: r, events: [], count: 0 }, keys: gate && r.fields.length ? [...new Set(r.fields.map(fieldKey))] : null, evaluated: 0, stops: 0, unevaluated: 0, first: '' });
  }
  const gl = [...groups.values()];
  let scanned = 0;
  // Evaluations queued, then run by batches under one time budget (a timer per batch costs nothing, one per
  // evaluation would): pair i is rule qa[i] on event qx[i] (as the rule sees it; qe[i] as read). The batch only
  // computes; the results are recorded afterwards, so that an evaluation stopped halfway can be run again.
  let qa: Active[] = [], qx: SigmaEvent[] = [], qe: SigmaEvent[] = [];
  const budget = untrustedRegexMs();
  const flush = () => {
    const n = qa.length;
    if (!n) return;
    const res = new Uint8Array(n); // 0: no match, 1: match, 2: rule switched off before this evaluation
    let i = 0;
    while (i < n) {
      try {
        timeboxed(() => { for (; i < n; i++) { const a = qa[i]; res[i] = a.stops >= SIGMA_MAX_STOPS ? 2 : a.r.match!(qx[i]) ? 1 : 0; } }, budget);
      } catch (x) {
        if (!(x instanceof TimeUp)) throw x;
        // The evaluation under way when the batch ran out of time: alone, under its own budget
        const a = qa[i], e = qx[i];
        try { res[i] = timeboxed(() => (a.r.match!(e) ? 1 : 0), budget); } catch (y) {
          if (!(y instanceof TimeUp)) throw y;
          res[i] = 0;
          if (!a.stops++) a.first = qe[i].ref;
        }
        i++;
      }
    }
    for (let j = 0; j < n; j++) {
      const a = qa[j];
      if (res[j] === 2) a.unevaluated++;
      else if (res[j] === 1) { a.hit.count++; if (a.hit.events.length < keep) a.hit.events.push(qe[j]); }
    }
    qa = []; qx = []; qe = [];
  };
  const feed = (e0: SigmaEvent) => {
    scanned++;
    let fp: string | undefined;
    for (const g of gl) {
      if (!g.pre(e0)) continue;
      g.events++;
      let e = e0;
      // Security 4688/4689: Sigma taxonomy fields made available under their Sigma names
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
        if (a.stops >= SIGMA_MAX_STOPS) { a.unevaluated++; continue; }
        qa.push(a); qx.push(e); qe.push(e0);
      }
    }
    if (qa.length >= 32_768) flush();
  };
  const done = (): SigmaRun => {
    flush();
    const missingFields: Record<string, number> = {}, emptySources: SigmaRun['emptySources'] = [], noCommonField: Record<string, number> = {};
    for (const g of gl) {
      if (!g.events) { emptySources.push({ source: g.label, rules: g.rules.length }); continue; }
      for (const a of g.rules) {
        if (a.keys && !a.evaluated) { const p = a.r.logsource.product ?? '(no product)'; noCommonField[p] = (noCommonField[p] ?? 0) + 1; continue; }
        for (const n of new Set(a.r.fields)) if (!g.seen.has(fieldKey(n))) missingFields[n] = (missingFields[n] ?? 0) + 1;
      }
    }
    const byCount = (o: Record<string, number>) => Object.fromEntries(Object.entries(o).sort((a, b) => b[1] - a[1]));
    const stopped = gl.flatMap((g) => g.rules).filter((a) => a.stops).map((a) => ({ rule: a.r, stops: a.stops, unevaluated: a.unevaluated, first: a.first }));
    return { hits: gl.flatMap((g) => g.rules.map((a) => a.hit)).filter((h) => h.count), notApplicable, unsupported, scanned, emptySources: emptySources.sort((a, b) => b.rules - a.rules), missingFields: byCount(missingFields), noCommonField: byCount(noCommonField), stopped, budgetMs: budget };
  };
  return { feed, done };
}
