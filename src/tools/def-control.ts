// Réglages, remise à zéro, vérification d'attentes, comparaison de lots de preuves.
import { readFileSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Registry, Tool } from '../core/registry.ts';
import { canon } from '../core/db.ts';
import { listSettings, resetSetting, setSetting } from '../core/settings.ts';
import { render } from '../core/render.ts';
import { TARGET } from './def-session.ts';

/** Valeur à un chemin « a.b[0].c » ; « * » parcourt une liste. */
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
const OPS = ['=', '!=', '>', '>=', '<', '<=', 'contient', 'absent', 'regex', 'existe', 'manque'];
function judge(op: string, got: any, want: any): boolean {
  const num = (v: any) => (Array.isArray(v) ? v.length : typeof v === 'number' ? v : Number(v)), s = typeof got === 'string' ? got : canon(got ?? null);
  switch (op) {
    case '=': return canon(got ?? null) === canon(want ?? null) || (typeof got !== 'object' && String(got) === String(want));
    case '!=': return !judge('=', got, want);
    case '>': return num(got) > Number(want); case '>=': return num(got) >= Number(want); case '<': return num(got) < Number(want); case '<=': return num(got) <= Number(want);
    case 'contient': return Array.isArray(got) && got.some((x) => judge('=', x, want)) ? true : s.includes(typeof want === 'string' ? want : canon(want));
    case 'absent': return !judge('contient', got, want);
    case 'regex': return new RegExp(String(want), 'i').test(s);
    case 'existe': return got !== undefined && got !== null && !(Array.isArray(got) && !got.length);
    case 'manque': return !judge('existe', got, want);
    default: throw new InputError(`Opération inconnue « ${op} ». Possibles : ${OPS.join(', ')}`);
  }
}
const readBundle = (p: string): any => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch (e: any) { throw new InputError(`Lot illisible (${p}) : ${e.message}`); } };

export const controlTools = (reg: Registry): Tool[] => [
  {
    name: 'settings', group: 'session', title: 'Réglages', desc: 'Réglages durables : processus parallèles, longueur des résultats, durée d’analyse, mémoire, profil MCP, serveurs de symboles. Les droits (exécution, réseau, appareil, écriture) ne se changent que par « revelix policy ».',
    input: { action: t.oneOf(['list', 'set', 'reset'] as const, 'action', { def: 'list' }), key: t.str('réglage'), value: t.str('valeur (set)') },
    run: (a) => {
      if (a.action === 'list') return { data: listSettings(), noEvidence: true };
      if (a.action === 'set') { if (!a.key || a.value === undefined) throw new InputError('Indiquez key et value.'); return { data: setSetting(a.key, a.value), noEvidence: true }; }
      return { data: resetSetting(a.key), noEvidence: true };
    },
  },
  {
    name: 'forget', group: 'knowledge', title: 'Effacer des connaissances', writes: true, desc: 'Efface de la base locale les preuves, annotations, questions, signatures ou caches d’une cible (ou de toutes). Sans confirm=true, montre seulement ce qui serait effacé. La cible elle-même n’est jamais touchée.',
    input: { target: TARGET, what: t.oneOf(['evidence', 'notes', 'unknowns', 'signatures', 'journal', 'cache', 'all'] as const, 'quoi', { def: 'evidence' }), everything: t.bool('toutes les cibles', { def: false }), older_days: t.int('seulement ce qui date de plus de n jours (preuves, cache, questions, annotations)'), confirm: t.bool('effacer pour de bon', { def: false }) },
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
        res.push({ table: tb, lignes: n, etat: a.confirm ? 'effacées' : 'seraient effacées' });
      }
      if (a.confirm && sha && ['notes', 'all'].includes(a.what)) c.target().invalidate();
      return { data: res, noEvidence: true, limits: a.confirm ? [] : ['rien n’a été effacé : relancez avec confirm=true'] };
    },
  },
  {
    name: 'check', group: 'workflow', title: 'Vérifier des attentes', desc: 'Vérifie une liste d’attentes : chacune lance un outil (ou relit une preuve) et compare un champ de son résultat. Ex. [{"outil":"hardening","champ":"pie","op":"=","valeur":"oui"}]. Opérations : = != > >= < <= contient absent regex existe manque.',
    input: { target: TARGET, checks: t.any('liste JSON d’attentes {nom, outil, args, preuve, champ, op, valeur}'), path: t.str('fichier JSON contenant cette liste') },
    run: async (a, c) => {
      let l = a.checks;
      if (typeof l === 'string') { try { l = JSON.parse(l); } catch (e: any) { throw new InputError(`checks : JSON invalide (${e.message})`); } }
      if (a.path) { try { l = JSON.parse(c.session.readFile(a.path).toString('utf8')); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(`Fichier d’attentes illisible : ${e.message}`); } }
      if (l && !Array.isArray(l) && Array.isArray(l.attentes ?? l.checks)) l = l.attentes ?? l.checks;
      if (!Array.isArray(l) || !l.length) throw new InputError('Indiquez « checks » (liste) ou « path ».');
      if (l.length > 500) throw new InputError('500 attentes au maximum.');
      const cache = new Map<string, any>(), rows: any[] = [];
      for (const [i, q] of l.entries()) {
        if (c.signal.aborted) break;
        c.progress(i, l.length, q.nom ?? q.outil ?? '');
        const op = q.op ?? (q.valeur === undefined && q.value === undefined ? 'existe' : '='), want = q.valeur ?? q.value, tool = q.outil ?? q.tool, field = q.champ ?? q.path;
        const row: any = { nom: q.nom ?? q.name ?? `${tool ?? q.preuve ?? '?'} ${field ?? ''} ${op} ${want === undefined ? '' : canon(want)}`.replace(/\s+/g, ' ').trim() };
        try {
          if (!OPS.includes(op)) judge(op, undefined, undefined);
          let v: any;
          const ev = q.preuve ?? q.evidence;
          if (ev) { const e = c.session.db.evidence(ev); if (!e) throw new InputError(`preuve inconnue ${ev}`); v = e.result; }
          else {
            if (!tool) throw new InputError('« outil » ou « preuve » manquant');
            const spec = reg.get(tool);
            if (spec.writes || spec.perm) throw new InputError(`« ${tool} » écrit ou exécute : non utilisable dans une vérification`);
            const args = { ...(spec.input.target && a.target && !q.args?.target ? { target: a.target } : {}), ...(q.args ?? {}) }, k = tool + canon(args);
            if (!cache.has(k)) { const r = (await reg.call(tool, args, c.session, { signal: c.signal, raw: true })).out; cache.set(k, r.data ?? r.text); }
            v = cache.get(k);
          }
          const got = pick(v, field), ok = judge(op, got, want);
          Object.assign(row, { resultat: ok ? 'conforme' : 'ÉCART', observe: got === undefined ? 'absent' : (typeof got === 'string' ? got : render(got)).slice(0, 200) });
        } catch (e: any) { Object.assign(row, { resultat: 'ERREUR', observe: e.message }); }
        rows.push(row);
      }
      const n = (r: string) => rows.filter((x) => x.resultat === r).length;
      return { data: { attentes: l.length, conformes: n('conforme'), ecarts: n('ÉCART'), erreurs: n('ERREUR'), verdict: n('conforme') === l.length ? 'tout est conforme' : 'non conforme', detail: rows } };
    },
  },
  {
    name: 'evidence_compare', group: 'knowledge', title: 'Comparer deux lots de preuves', desc: 'Compare deux lots écrits par evidence_export : preuves communes, ajoutées, disparues ou au résultat changé, annotations et questions.',
    input: { first: t.req('premier lot JSON'), second: t.req('second lot JSON'), limit: t.int('nombre', { def: 100 }) },
    run: (a, c) => {
      const A = readBundle(c.session.path(a.first)), B = readBundle(c.session.path(a.second)), ev = (j: any): any[] => j.preuves ?? j.evidence ?? [], key = (e: any) => `${e.tool ?? e.outil} ${canon(e.args ?? {})}`, body = (e: any) => canon(e.result ?? e.resultat ?? null);
      const ma = new Map(ev(A).map((e) => [key(e), e])), mb = new Map(ev(B).map((e) => [key(e), e])), changed: any[] = [], added: any[] = [], gone: any[] = [];
      let same = 0;
      for (const [k, e] of mb) { const o = ma.get(k); if (!o) added.push(k); else if (body(o) === body(e)) same++; else { const x = body(o), y = body(e); let i = 0; while (i < x.length && x[i] === y[i]) i++; changed.push({ preuve: k.slice(0, 160), avant: x.slice(Math.max(0, i - 30), i + 120), apres: y.slice(Math.max(0, i - 30), i + 120) }); } }
      for (const k of ma.keys()) if (!mb.has(k)) gone.push(k);
      const notes = (j: any) => new Map<string, string>((j.annotations ?? j.notes ?? []).map((n: any) => [`${n.kind ?? n.genre} ${n.addr ?? n.adresse} ${n.key ?? n.cle ?? ''}`, String(n.value ?? n.valeur)])), na = notes(A), nb = notes(B);
      const qs = (j: any) => new Map<string, string>((j.questions ?? j.unknowns ?? []).map((q: any) => [String(q.question), String(q.status ?? q.etat)])), qa = qs(A), qb = qs(B);
      const sha = (j: any) => j.sha256 ?? j.cible?.sha256 ?? j.target?.sha256;
      return { data: { meme_cible: sha(A) && sha(A) === sha(B) ? 'oui' : 'non', preuves: { identiques: same, changees: changed.length, ajoutees: added.length, disparues: gone.length }, changees: changed.slice(0, a.limit), ajoutees: added.slice(0, a.limit), disparues: gone.slice(0, a.limit), annotations: { ajoutees: [...nb].filter(([k]) => !na.has(k)).map(([k, v]) => `${k} = ${v}`).slice(0, a.limit), changees: [...nb].filter(([k, v]) => na.has(k) && na.get(k) !== v).map(([k, v]) => `${k} : ${na.get(k)} → ${v}`).slice(0, a.limit), retirees: [...na].filter(([k]) => !nb.has(k)).map(([k, v]) => `${k} = ${v}`).slice(0, a.limit) }, questions: { ajoutees: [...qb.keys()].filter((k) => !qa.has(k)), changees: [...qb].filter(([k, v]) => qa.has(k) && qa.get(k) !== v).map(([k, v]) => `${k} : ${qa.get(k)} → ${v}`) } }, noEvidence: true };
    },
  },
];
