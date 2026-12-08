// Settings, reset, checking expectations, comparing evidence batches.
import { readFileSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Registry, Tool } from '../core/registry.ts';
import { canon } from '../core/db.ts';
import { listSettings, resetSetting, setSetting } from '../core/settings.ts';
import { render } from '../core/render.ts';
import { TARGET } from './def-session.ts';
import { LEGACY_STATE } from './def-nav.ts';
import { cutList, cutText } from '../util/cut.ts';

/** Value at a path “a.b[0].c”; “*” walks a list. */
export function pick(v: any, path?: string): any {
  if (!path) return v;
  let cur: any[] = [v], many = false;
  for (const k of path.replace(/\[(\d+|\*)\]/g, '.$1').split('.').filter(Boolean)) {
    if (k === '*') { many = true; cur = cur.flatMap((x) => (Array.isArray(x) ? x : x && typeof x === 'object' ? Object.values(x) : [])); }
    else if (k === 'length') cur = cur.map((x) => (x === null || x === undefined ? undefined : typeof x === 'object' && !Array.isArray(x) ? Object.keys(x).length : x.length));
    else cur = cur.map((x) => (x === null || x === undefined ? undefined : x[k])).filter((x) => x !== undefined);
  }
  return many ? cur : cur[0];
}
const OPS = ['=', '!=', '>', '>=', '<', '<=', 'contains', 'absent', 'regex', 'exists', 'missing'];
function judge(op: string, got: any, want: any): boolean {
  const num = (v: any) => (Array.isArray(v) ? v.length : typeof v === 'number' ? v : Number(v)), s = typeof got === 'string' ? got : canon(got ?? null);
  switch (op) {
    case '=': return canon(got ?? null) === canon(want ?? null) || (typeof got !== 'object' && String(got) === String(want));
    case '!=': return !judge('=', got, want);
    case '>': return num(got) > Number(want); case '>=': return num(got) >= Number(want); case '<': return num(got) < Number(want); case '<=': return num(got) <= Number(want);
    case 'contains': return Array.isArray(got) && got.some((x) => judge('=', x, want)) ? true : s.includes(typeof want === 'string' ? want : canon(want));
    case 'absent': return !judge('contains', got, want);
    case 'regex': return new RegExp(String(want), 'i').test(s);
    case 'exists': return got !== undefined && got !== null && !(Array.isArray(got) && !got.length);
    case 'missing': return !judge('exists', got, want);
    default: throw new InputError(`Unknown operation “${op}”. Possible: ${OPS.join(', ')}`);
  }
}
const readBundle = (p: string): any => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch (e: any) { throw new InputError(`Unreadable batch (${p}): ${e.message}`); } };

export const controlTools = (reg: Registry): Tool[] => [
  {
    name: 'settings', group: 'session', title: 'Settings', desc: 'Persistent settings: parallel processes, result length, analysis time, memory, MCP profile, symbol servers. Permissions (execution, network, device, writing) only change through “revelix policy”.',
    input: { action: t.oneOf(['list', 'set', 'reset'] as const, 'action', { def: 'list' }), key: t.str('setting'), value: t.str('value (set)') },
    run: (a) => {
      if (a.action === 'list') return { data: listSettings(), noEvidence: true };
      if (a.action === 'set') { if (!a.key || a.value === undefined) throw new InputError('Give key and value.'); return { data: setSetting(a.key, a.value), noEvidence: true }; }
      return { data: resetSetting(a.key), noEvidence: true };
    },
  },
  {
    name: 'forget', group: 'knowledge', title: 'Erase knowledge', writes: true, desc: 'Erases from the local database the evidence, annotations, questions, signatures or caches of a target (or of all targets). Without confirm=true, only shows what would be erased. The target itself is never touched.',
    input: { target: TARGET, what: t.oneOf(['evidence', 'notes', 'unknowns', 'signatures', 'journal', 'cache', 'all'] as const, 'what to erase', { def: 'evidence' }), everything: t.bool('all targets', { def: false }), older_days: t.int('only what is older than n days (evidence, cache, questions, annotations)'), confirm: t.bool('erase for good', { def: false }) },
    run: (a, c) => {
      const d = c.session.db.raw, sha = a.everything ? undefined : c.target().sha256, before = a.older_days !== undefined ? Date.now() - a.older_days * 864e5 : undefined;
      const TABLES: Record<string, string[]> = { evidence: ['evidence'], notes: ['notes', 'history'], unknowns: ['unknowns'], signatures: ['feats'], journal: ['journal'], cache: ['cache'], all: ['evidence', 'notes', 'history', 'unknowns', 'feats', 'journal', 'cache'] };
      const res: any[] = [];
      for (const tb of TABLES[a.what]) {
        const w: string[] = [], p: any[] = [];
        if (sha && tb !== 'cache') { w.push('sha=?'); p.push(sha); }
        if (before !== undefined && !['feats', 'journal'].includes(tb)) { w.push('ts<?'); p.push(before); }
        const q = w.length ? ` WHERE ${w.join(' AND ')}` : '', n = Number((d.prepare(`SELECT count(*) AS n FROM ${tb}${q}`).get(...p) as any).n);
        if (a.confirm && n) d.prepare(`DELETE FROM ${tb}${q}`).run(...p);
        res.push({ table: tb, lines: n, state: a.confirm ? 'erased' : 'would be erased' });
      }
      if (a.confirm && sha && ['notes', 'all'].includes(a.what)) c.target().invalidate();
      return { data: res, noEvidence: true, limits: a.confirm ? [] : ['nothing was erased: run again with confirm=true'] };
    },
  },
  {
    name: 'check', group: 'workflow', title: 'Check expectations', desc: 'Checks a list of expectations: each runs a tool (or reads back a piece of evidence) and compares a field of its result. E.g. [{"tool":"hardening","field":"PIE","op":"=","value":true}]. Operations: = != > >= < <= contains absent regex exists missing.',
    input: { target: TARGET, checks: t.any('JSON list of expectations {name, tool, args, evidence, field, op, value}'), path: t.str('JSON file containing this list') },
    run: async (a, c) => {
      let l = a.checks;
      if (typeof l === 'string') { try { l = JSON.parse(l); } catch (e: any) { throw new InputError(`checks: invalid JSON (${e.message})`); } }
      if (a.path) { try { l = JSON.parse(c.session.readFile(a.path).toString('utf8')); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(`Unreadable expectations file: ${e.message}`); } }
      if (l && !Array.isArray(l) && Array.isArray(l.expectations ?? l.checks)) l = l.expectations ?? l.checks;
      if (!Array.isArray(l) || !l.length) throw new InputError('Give “checks” (list) or “path”.');
      if (l.length > 500) throw new InputError('500 expectations at most.');
      const cache = new Map<string, any>(), rows: any[] = [];
      for (const [i, q] of l.entries()) {
        if (c.signal.aborted) break;
        c.progress(i, l.length, q.name ?? q.tool ?? '');
        const op = q.op ?? (q.value === undefined ? 'exists' : '='), want = q.value, tool = q.tool, field = q.field ?? q.path;
        const row: any = { name: q.name ?? `${tool ?? q.evidence ?? '?'} ${field ?? ''} ${op} ${want === undefined ? '' : canon(want)}`.replace(/\s+/g, ' ').trim() };
        try {
          if (!OPS.includes(op)) judge(op, undefined, undefined);
          let v: any;
          const ev = q.evidence;
          if (ev) { const e = c.session.db.evidence(ev); if (!e) throw new InputError(`unknown evidence ${ev}`); v = e.result; }
          else {
            if (!tool) throw new InputError('“tool” or “evidence” missing');
            const spec = reg.get(tool);
            if (spec.writes || spec.perm) throw new InputError(`“${tool}” writes or executes: cannot be used in a check`);
            const args = { ...(spec.input.target && a.target && !q.args?.target ? { target: a.target } : {}), ...(q.args ?? {}) }, k = tool + canon(args);
            if (!cache.has(k)) { const r = (await reg.call(tool, args, c.session, { signal: c.signal, raw: true })).out; cache.set(k, r.data ?? r.text); }
            v = cache.get(k);
          }
          const got = pick(v, field), ok = judge(op, got, want);
          Object.assign(row, { result: ok ? 'met' : 'NOT MET', observed: got === undefined ? 'absent' : cutText(typeof got === 'string' ? got : render(got), 200) });
        } catch (e: any) { Object.assign(row, { result: 'ERROR', observed: e.message }); }
        rows.push(row);
      }
      const n = (r: string) => rows.filter((x) => x.result === r).length;
      return { data: { expectations: l.length, met: n('met'), not_met: n('NOT MET'), errors: n('ERROR'), verdict: n('met') === l.length ? 'all expectations met' : 'expectations not met', detail: rows } };
    },
  },
  {
    name: 'evidence_compare', group: 'knowledge', title: 'Compare two evidence exports', desc: 'Compares two exports written by evidence_export: common evidence, added, removed or with a changed result, annotations and questions.',
    input: { first: t.req('first JSON export'), second: t.req('second JSON export'), limit: t.int('count', { def: 100 }) },
    run: (a, c) => {
      const A = readBundle(c.session.path(a.first)), B = readBundle(c.session.path(a.second)), ev = (j: any): any[] => j.evidence ?? j.preuves ?? [], key = (e: any) => `${e.tool ?? e.outil} ${canon(e.args ?? {})}`, body = (e: any) => canon(e.result ?? e.resultat ?? null); // 2.x exports: French keys read too
      const ma = new Map(ev(A).map((e) => [key(e), e])), mb = new Map(ev(B).map((e) => [key(e), e])), changed: any[] = [], added: any[] = [], gone: any[] = [];
      let same = 0;
      for (const [k, e] of mb) { const o = ma.get(k); if (!o) added.push(k); else if (body(o) === body(e)) same++; else { const x = body(o), y = body(e); let i = 0; while (i < x.length && x[i] === y[i]) i++; changed.push({ evidence: cutText(k, 160), first_difference_at: i, before: x.slice(Math.max(0, i - 30), i + 120), after: y.slice(Math.max(0, i - 30), i + 120) }); } }
      for (const k of ma.keys()) if (!mb.has(k)) gone.push(k);
      const notes = (j: any) => new Map<string, string>((j.annotations ?? j.notes ?? []).map((n: any) => [`${n.kind ?? n.genre} ${n.addr ?? n.address ?? n.adresse} ${n.key ?? n.cle ?? ''}`, String(n.value ?? n.valeur)])), na = notes(A), nb = notes(B);
      const qs = (j: any) => new Map<string, string>((j.questions ?? j.unknowns ?? []).map((q: any) => [String(q.question), String(LEGACY_STATE[q.status] ?? q.status ?? q.state)])), qa = qs(A), qb = qs(B);
      const sha = (j: any) => j.sha256 ?? j.target?.sha256 ?? j.cible?.sha256;
      return { data: { same_target: sha(A) && sha(A) === sha(B) ? 'yes' : 'no', evidence: { identical: same, changed: changed.length, added: added.length, removed: gone.length }, changed: cutList(changed, a.limit), added: cutList(added, a.limit), removed: cutList(gone, a.limit), annotations: { added: cutList([...nb].filter(([k]) => !na.has(k)).map(([k, v]) => `${k} = ${v}`), a.limit), changed: cutList([...nb].filter(([k, v]) => na.has(k) && na.get(k) !== v).map(([k, v]) => `${k}: ${na.get(k)} → ${v}`), a.limit), removed: cutList([...na].filter(([k]) => !nb.has(k)).map(([k, v]) => `${k} = ${v}`), a.limit) }, questions: { added: [...qb.keys()].filter((k) => !qa.has(k)), changed: [...qb].filter(([k, v]) => qa.has(k) && qa.get(k) !== v).map(([k, v]) => `${k}: ${qa.get(k)} → ${v}`) } }, noEvidence: true };
    },
  },
];
