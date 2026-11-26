// Chaînes que « strings » ne voit pas : construites sur la pile, ou masquées par un XOR / une addition d'un octet.
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { stackStrings, xorSearch } from '../native/hidden.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };

export const hiddenTools: Tool[] = [
  {
    name: 'stack_strings', group: 'data', title: 'Chaînes construites sur la pile', desc: 'Chaînes écrites octet par octet dans le cadre de pile (mov [rsp+n], imm ; registre chargé puis copié ; push imm32), invisibles pour strings : x86 et x64. Par fonction, avec l’adresse de la première écriture.',
    input: { target: TARGET, func: t.str('fonction (sinon : toutes)'), min: t.int('caractères au moins', { def: 4, min: 2, max: 64 }), filter: t.str('regex sur le texte'), limit: t.int('résultats', { def: 200, min: 1, max: 20000 }) },
    run: (a, c) => {
      const x = c.target();
      if (!x.isNative) throw new InputError('stack_strings s’applique au code natif x86/x64.');
      const p = x.program, an = x.analysis;
      if (p.arch.cpu !== 'x86' && p.arch.cpu !== 'x64') throw new InputError(`Processeur ${p.arch.display} : stack_strings ne traite que x86 et x64.`);
      const f = rx(a.filter), fns = a.func ? [x.func(a.func)] : an.list.filter((g) => !g.isImport), rows: any[] = [];
      let total = 0;
      for (const g of fns) for (const s of stackStrings(p, g, a.min)) {
        if (f && !f.test(s.text)) continue;
        total++;
        if (rows.length < a.limit) rows.push({ adresse: p.fmt(s.at), fonction: an.display(g), texte: s.text, ...(s.wide ? { codage: 'utf16le' } : {}) });
      }
      return { data: rows.length ? rows : 'aucune chaîne construite sur la pile', limits: total > rows.length ? [`${total} chaînes, ${rows.length} affichées (limit)`] : [], next: ['decompile', 'xrefs'] };
    },
  },
  {
    name: 'xor_search', group: 'data', title: 'Chaînes masquées par XOR', desc: 'Texte masqué par un XOR ou une addition d’un octet (adresses, URL, API, chemins, en-tête PE « This program… ») : clé, position et texte décodé. Une seule passe quel que soit le nombre de clés.',
    input: { target: TARGET, min: t.int('caractères au moins', { def: 6, min: 4, max: 200 }), filter: t.str('regex sur le texte décodé'), limit: t.int('résultats', { def: 100, min: 1, max: 5000 }) },
    run: (a, c) => {
      const x = c.target(), f = rx(a.filter), hits = xorSearch(x.data, { min: a.min, max: 20000 }).filter((h) => !f || f.test(h.text));
      const p = x.isNative ? x.program : null, va = (o: number) => { if (!p) return undefined; const s = p.segs.find((g) => g.fileOff >= 0 && o >= g.fileOff && o < g.fileOff + g.data.length); return s ? p.fmt(s.start + o - s.fileOff) : undefined; };
      const keys = new Map<string, number>();
      for (const h of hits) { const k = `${h.method} 0x${h.key.toString(16).padStart(2, '0')}`; keys.set(k, (keys.get(k) ?? 0) + 1); }
      const rows = hits.slice(0, a.limit).map((h) => ({ decalage: '0x' + h.off.toString(16), ...(va(h.off) ? { adresse: va(h.off) } : {}), methode: h.method, cle: '0x' + h.key.toString(16).padStart(2, '0'), indice: h.marker, texte: h.text.length > 200 ? h.text.slice(0, 197) + '…' : h.text }));
      return { data: rows.length ? { cles: Object.fromEntries([...keys].sort((m, n) => n[1] - m[1])), resultats: rows } : 'aucun texte masqué par un octet (XOR ou addition) trouvé', limits: hits.length > rows.length ? [`${hits.length} résultats, ${rows.length} affichés (limit)`] : [], next: ['read', 'scan_embedded'] };
    },
  },
];
