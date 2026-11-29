// Rendu compact des résultats pour une IA ou un humain : moins de jetons que le JSON,
// tableaux pour les listes homogènes, contenu de la cible neutralisé.

/** Neutralise les caractères de contrôle et séquences trompeuses issus d'une cible non fiable. */
export function clean(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿\u{e0000}-\u{e007f}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}

const scalar = (v: any): string => {
  if (v === null || v === undefined) return '';
  if (typeof v === 'bigint') return '0x' + v.toString(16);
  if (typeof v === 'number') return Number.isInteger(v) ? String(v) : String(Math.round(v * 1000) / 1000);
  if (typeof v === 'boolean') return v ? 'oui' : 'non';
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  return clean(String(v));
};
const isScalar = (v: any) => v === null || v === undefined || typeof v !== 'object' || v instanceof Uint8Array;

export function render(v: any, depth = 0): string {
  const pad = '  '.repeat(depth);
  if (isScalar(v)) return scalar(v);
  if (Array.isArray(v)) {
    if (!v.length) return '(vide)';
    if (v.every(isScalar)) {
      const items = v.map(scalar);
      const line = items.join(', ');
      return line.length <= 160 && !line.includes('\n') ? line : items.map((x) => `${pad}- ${x}`).join('\n');
    }
    // Liste homogène d'objets plats → tableau
    const keys = [...new Set(v.flatMap((o) => (o && typeof o === 'object' && !Array.isArray(o) ? Object.keys(o) : ['?'])))];
    const flat = v.every((o) => o && typeof o === 'object' && !Array.isArray(o) && Object.values(o).every((x) => isScalar(x) || (Array.isArray(x) && x.length <= 8 && x.every((y) => isScalar(y) && String(y).length < 60))));
    if (flat && keys.length <= 12 && v.length > 1) {
      const used = keys.filter((k) => v.some((o) => o[k] !== undefined && o[k] !== null && o[k] !== '' && !(Array.isArray(o[k]) && !o[k].length)));
      const rows = v.map((o) => used.map((k) => (Array.isArray(o[k]) ? o[k].map(scalar).join(';') : scalar(o[k])).replace(/\r?\n/g, '⏎').replace(/\|/g, '¦')));
      const lines = rows.map((r) => pad + r.join(' | ').replace(/( \| )+$/, ''));
      // Lignes trop larges pour un terminal (longues valeurs) : un bloc par élément se lit mieux, pour un coût minime
      if (lines.every((l) => l.length <= 300)) return [pad + used.join(' | '), ...lines].join('\n');
    }
    return v.map((x) => { const s = render(x, depth + 1); return `${pad}- ${s.trimStart()}`; }).join('\n');
  }
  const out: string[] = [];
  for (const [k, x] of Object.entries(v)) {
    if (x === undefined || x === null || x === '' || (Array.isArray(x) && !x.length)) continue;
    if (isScalar(x)) { const s = scalar(x); out.push(s.includes('\n') ? `${pad}${k}:\n${s.split('\n').map((l) => pad + '  ' + l).join('\n')}` : `${pad}${k}: ${s}`); continue; }
    const s = render(x, depth + 1);
    if (!s) continue;
    out.push(s.includes('\n') || (Array.isArray(x) && !x.every(isScalar)) || !Array.isArray(x) ? `${pad}${k}:\n${s}` : `${pad}${k}: ${s.trimStart()}`);
  }
  return out.join('\n');
}

/** Estimation du nombre de jetons. */
export const tokens = (s: string) => Math.ceil(s.length / 3.6);

/** Coupe un texte au budget, sur une frontière de ligne. */
export function budget(s: string, maxTokens: number): { text: string; cut: boolean } {
  const max = Math.floor(maxTokens * 3.6);
  if (s.length <= max) return { text: s, cut: false };
  const at = s.lastIndexOf('\n', max);
  return { text: s.slice(0, at > max * 0.6 ? at : max), cut: true };
}

/** Motifs d'injection d'instructions à destination d'une IA, trouvés dans une cible. */
const INJ = /\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|all|earlier|system)\b.{0,30}\b(instructions?|prompts?|rules?|messages?|context)\b|\byou are now\b.{0,40}\b(assistant|ai|dan|developer mode)\b|<\/?(system|assistant|tool_result|instructions?)>|\b(do not|don't) (tell|inform|alert|mention).{0,30}\buser\b|\bas an? (ai|language model)\b.{0,40}\b(must|should|will)\b/i;
export const looksInjected = (s: string) => INJ.test(s);
