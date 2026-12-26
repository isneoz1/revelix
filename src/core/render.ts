// Compact rendering of results for an AI or a human: fewer tokens than JSON,
// tables for homogeneous lists, target content neutralized.

/** Neutralizes control characters and misleading sequences coming from an untrusted target. */
export function clean(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}

/** Three decimals when they tell the value to 0.05%, otherwise four significant digits: a small number never reads 0. */
export function real(v: number): string {
  const r = Math.round(v * 1000) / 1000;
  return String(!Number.isFinite(v) || Math.abs(r - v) <= Math.abs(v) * 5e-4 ? r : Number(v.toPrecision(4)));
}
const scalar = (v: any): string => {
  if (v === null || v === undefined) return '';
  if (typeof v === 'bigint') return '0x' + v.toString(16);
  if (typeof v === 'number') return Number.isInteger(v) ? String(v) : real(v);
  if (typeof v === 'boolean') return v ? 'yes' : 'no';
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  return clean(String(v));
};
const isScalar = (v: any) => v === null || v === undefined || typeof v !== 'object' || v instanceof Uint8Array;

export function render(v: any, depth = 0): string {
  const pad = '  '.repeat(depth);
  if (isScalar(v)) return scalar(v);
  if (Array.isArray(v)) {
    if (!v.length) return '(empty)';
    if (v.every(isScalar)) {
      const items = v.map(scalar);
      const line = items.join(', ');
      return line.length <= 160 && !line.includes('\n') ? line : items.map((x) => `${pad}- ${x}`).join('\n');
    }
    // Homogeneous list of flat objects → table
    const keys = [...new Set(v.flatMap((o) => (o && typeof o === 'object' && !Array.isArray(o) ? Object.keys(o) : ['?'])))];
    const flat = v.every((o) => o && typeof o === 'object' && !Array.isArray(o) && Object.values(o).every((x) => isScalar(x) || (Array.isArray(x) && x.length <= 8 && x.every((y) => isScalar(y) && String(y).length < 60))));
    if (flat && keys.length <= 12 && v.length > 1) {
      const used = keys.filter((k) => v.some((o) => o[k] !== undefined && o[k] !== null && o[k] !== '' && !(Array.isArray(o[k]) && !o[k].length)));
      const rows = v.map((o) => used.map((k) => (Array.isArray(o[k]) ? o[k].map(scalar).join(';') : scalar(o[k])).replace(/\r?\n/g, '⏎').replace(/(\\*)\|/g, '$1$1\\|')));
      const lines = rows.map((r) => pad + r.join(' | ').replace(/(?<! \| )( \| )+$/, ''));
      // Lines too wide for a terminal (long values): one block per element reads better, at a tiny cost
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

/** Estimate of the number of tokens. */
export const tokens = (s: string) => Math.ceil(s.length / 3.6);

/** Cuts a text to the budget, on a line boundary. */
export function budget(s: string, maxTokens: number): { text: string; cut: boolean } {
  const max = Math.floor(maxTokens * 3.6);
  if (s.length <= max) return { text: s, cut: false };
  const at = s.lastIndexOf('\n', max);
  return { text: s.slice(0, at > max * 0.6 ? at : max), cut: true };
}

/** Patterns of instruction injection aimed at an AI, found in a target. */
const INJ = /\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|all|earlier|system)\b.{0,30}\b(instructions?|prompts?|rules?|messages?|context)\b|\byou are now\b.{0,40}\b(assistant|ai|dan|developer mode)\b|<\/?(system|assistant|tool_result|instructions?)>|\b(do not|don't) (tell|inform|alert|mention).{0,30}\buser\b|\bas an? (ai|language model)\b.{0,40}\b(must|should|will)\b/i;
export const looksInjected = (s: string) => INJ.test(s);
