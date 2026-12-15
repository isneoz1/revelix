// JSON5 and JSONC: JSON with comments, trailing commas, unquoted names, single quotes and hexadecimal numbers
// (oh-package.json5, module.json5, tsconfig.json, .babelrc…). Nothing is evaluated.
export function parseJson5(text: string): any {
  const s = text.replace(/^\ufeff/, ''); let p = 0, depth = 0;
  const bad = (what: string): never => { const line = s.slice(0, p).split('\n').length; throw new SyntaxError(`JSON5: ${what} at line ${line}`); };
  const space = () => { for (;;) { while (p < s.length && /\s/.test(s[p])) p++; if (s[p] !== '/') return; if (s[p + 1] === '/') { while (p < s.length && s[p] !== '\n') p++; } else if (s[p + 1] === '*') { const e = s.indexOf('*/', p + 2); if (e < 0) bad('unfinished comment'); p = e + 2; } else return; } };
  const string = (): string => {
    const q = s[p++]; let o = '';
    for (;;) {
      if (p >= s.length) bad('unfinished string');
      const c = s[p++];
      if (c === q) return o;
      if (c !== '\\') { if (c === '\n') bad('line break in a string'); o += c; continue; }
      const e = s[p++];
      if (e === 'u') { const h = s.slice(p, p + 4); if (!/^[0-9a-f]{4}$/i.test(h)) bad('invalid \\u escape'); o += String.fromCharCode(parseInt(h, 16)); p += 4; }
      else if (e === 'x') { const h = s.slice(p, p + 2); if (!/^[0-9a-f]{2}$/i.test(h)) bad('invalid \\x escape'); o += String.fromCharCode(parseInt(h, 16)); p += 2; }
      else if (e === '\r') { if (s[p] === '\n') p++; } else if (e === '\n' || e === '\u2028' || e === '\u2029') { /* continued line */ }
      else o += ({ n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', v: '\v', 0: '\0' } as Record<string, string>)[e] ?? e;
    }
  };
  const value = (): any => {
    space(); const c = s[p];
    if (c === undefined) bad('unexpected end');
    if (c === '"' || c === "'") return string();
    if (c === '[' || c === '{') {
      if (++depth > 500) bad('too many nested levels');
      p++; const list: any[] = [], obj: Record<string, any> = {};
      for (;;) {
        space();
        if (s[p] === (c === '[' ? ']' : '}')) { p++; depth--; return c === '[' ? list : obj; }
        if (c === '[') list.push(value());
        else {
          let k: string;
          if (s[p] === '"' || s[p] === "'") k = string(); else { const m = /^[\p{ID_Start}$_][\p{ID_Continue}$\u200c\u200d-]*/u.exec(s.slice(p, p + 1024)); if (!m) bad('name expected'); k = m![0]; p += k.length; }
          space(); if (s[p] !== ':') bad('“:” expected'); p++;
          const v = value(); Object.defineProperty(obj, k, { value: v, enumerable: true, writable: true, configurable: true });
        }
        space(); if (s[p] === ',') p++; else if (s[p] !== ']' && s[p] !== '}') bad('“,” expected');
      }
    }
    const m = /^(?:true|false|null|[+-]?(?:Infinity|NaN|0x[0-9a-f]+|(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?))(?![\w$])/i.exec(s.slice(p, p + 400));
    if (!m) bad(`unexpected “${s.slice(p, p + 12)}”`);
    const w = m![0]; p += w.length;
    if (w === 'true' || w === 'false') return w === 'true'; if (w === 'null') return null;
    const neg = w[0] === '-', t = w.replace(/^[+-]/, ''), n = t === 'Infinity' ? Infinity : t === 'NaN' ? NaN : Number(t);
    return neg ? -n : n;
  };
  const v = value(); space(); if (p < s.length) bad(`unexpected “${s.slice(p, p + 12)}”`);
  return v;
}
