// YAML reader (subset): documents separated by “---”, mappings and sequences in indented blocks,
// plain, single-quoted or double-quoted scalars, literal “|” and folded “>” blocks, flow sequences and
// mappings “[a, b]” and “{a: b}”, comments. Enough for Sigma rules and common configuration
// files; anchors, aliases, tags and complex keys are not supported (stated error).

export class YamlError extends Error {}

const SPACE = /^\s*$/;
function stripComment(s: string): string {
  let q = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === q) { if (q === "'" && s[i + 1] === "'") { i++; continue; } q = ''; } else if (q === '"' && c === '\\') i++; continue; }
    if (c === "'" || c === '"') { if (i === 0 || /[\s[{,:]/.test(s[i - 1])) q = c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(s[i - 1]))) return s.slice(0, i).trimEnd();
  }
  return s.trimEnd();
}
function unquote(s: string, line: number): string {
  if (s[0] === "'") { if (!s.endsWith("'") || s.length < 2) throw new YamlError(`line ${line}: unclosed single quote`); return s.slice(1, -1).replace(/''/g, "'"); }
  if (!s.endsWith('"') || s.length < 2) throw new YamlError(`line ${line}: unclosed double quote`);
  const map: Record<string, string> = { n: '\n', t: '\t', r: '\r', '0': '\0', '\\': '\\', '"': '"', '/': '/', b: '\b', f: '\f', ' ': ' ' };
  return s.slice(1, -1).replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/g, (_, e: string) => (e.length > 1 ? String.fromCodePoint(parseInt(e.slice(1), 16)) : map[e] ?? e));
}
function plain(s: string): unknown {
  if (/^(null|Null|NULL|~)?$/.test(s)) return null;
  if (/^(true|True|TRUE)$/.test(s)) return true;
  if (/^(false|False|FALSE)$/.test(s)) return false;
  if (/^[-+]?(0|[1-9][0-9]*)$/.test(s)) { const n = Number(s); if (Number.isSafeInteger(n)) return n; }
  if (/^[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$/.test(s)) return Number(s);
  return s;
}
/** Flow sequence or mapping (“[a, 'b']”, “{k: v}”), nesting included. */
function flow(s: string, line: number): unknown {
  let p = 0;
  const ws = () => { while (p < s.length && /\s/.test(s[p])) p++; };
  const scalar = (stops: string): unknown => {
    ws();
    if (s[p] === '[' || s[p] === '{') return value();
    if (s[p] === "'" || s[p] === '"') {
      const q = s[p]; let j = p + 1;
      for (; j < s.length; j++) { if (s[j] === q) { if (q === "'" && s[j + 1] === "'") { j++; continue; } break; } if (q === '"' && s[j] === '\\') j++; }
      const t = s.slice(p, j + 1); p = j + 1; return unquote(t, line);
    }
    let j = p;
    while (j < s.length && !stops.includes(s[j])) j++;
    const t = s.slice(p, j).trim(); p = j; return plain(t);
  };
  const value = (): unknown => {
    ws();
    if (s[p] === '[') {
      p++; const out: unknown[] = [];
      for (;;) { ws(); if (s[p] === ']') { p++; return out; } out.push(scalar(',]')); ws(); if (s[p] === ',') { p++; continue; } if (s[p] === ']') { p++; return out; } throw new YamlError(`line ${line}: badly closed flow sequence`); }
    }
    if (s[p] === '{') {
      p++; const out: Record<string, unknown> = {};
      for (;;) {
        ws(); if (s[p] === '}') { p++; return out; }
        const k = scalar(':,}'); ws(); let v: unknown = null;
        if (s[p] === ':') { p++; v = scalar(',}'); }
        out[String(k)] = v; ws();
        if (s[p] === ',') { p++; continue; } if (s[p] === '}') { p++; return out; }
        throw new YamlError(`line ${line}: badly closed flow mapping`);
      }
    }
    return scalar('');
  };
  const v = value(); ws();
  if (p < s.length) throw new YamlError(`line ${line}: extra text after the flow value`);
  return v;
}
function scalarText(v: string, line: number): unknown {
  if (!v) return null;
  if (v[0] === '[' || v[0] === '{') return flow(v, line);
  if (v[0] === "'" || v[0] === '"') return unquote(v, line);
  if (v[0] === '&' || v[0] === '*' || (v[0] === '!' && !v.startsWith('!='))) throw new YamlError(`line ${line}: YAML anchors, aliases and tags not supported`);
  return plain(v);
}
/** Splits “key: value” (the colon must be followed by a space or the end of the line, outside quotes). */
function splitKey(t: string): [string, string] | null {
  if (t[0] === "'" || t[0] === '"') {
    const q = t[0]; let j = 1;
    for (; j < t.length; j++) { if (t[j] === q) { if (q === "'" && t[j + 1] === "'") { j++; continue; } break; } if (q === '"' && t[j] === '\\') j++; }
    if (t[j + 1] !== ':' || (t[j + 2] !== undefined && t[j + 2] !== ' ')) return null;
    return [unquote(t.slice(0, j + 1), 0), t.slice(j + 2).trim()];
  }
  for (let i = 0; i < t.length; i++) if (t[i] === ':' && (i + 1 === t.length || t[i + 1] === ' ' || t[i + 1] === '\t')) { const k = t.slice(0, i).trim(); if (!k || /^[[{]/.test(k)) return null; return [k, t.slice(i + 1).trim()]; }
  return null;
}

/** YAML documents of a text (the first “---” optional). */
export function parseYaml(src: string): unknown[] {
  const docs: { lines: string[]; first: number }[] = [{ lines: [], first: 1 }];
  src.replace(/^\ufeff/, '').split(/\r?\n/).forEach((l, i) => {
    if (/^---(\s|$)/.test(l)) { docs.push({ lines: [], first: i + 2 }); const rest = l.slice(3).trim(); if (rest && !rest.startsWith('#')) throw new YamlError(`line ${i + 1}: value on the “---” line not supported`); return; }
    if (/^\.\.\.\s*$/.test(l)) return;
    if (/^%/.test(l)) return; // directive
    docs[docs.length - 1].lines.push(l);
  });
  const out: unknown[] = [];
  for (const d of docs) { const v = parseDoc(d.lines, d.first); if (v !== undefined) out.push(v); }
  return out;
}

function parseDoc(raw: string[], first: number): unknown {
  let i = 0;
  const ind = (s: string) => s.length - s.trimStart().length;
  const blank = (s: string) => SPACE.test(s) || /^\s*#/.test(s);
  const skip = () => { while (i < raw.length && blank(raw[i])) i++; };
  const at = () => first + i;
  const isItem = (t: string) => t === '-' || t.startsWith('- ');
  /** Value continuing on the following, more indented lines (folded plain scalar, or unclosed quote). */
  const continued = (first: string, parent: number): string => {
    const quoted = first[0] === "'" || first[0] === '"';
    const closed = (s: string) => { if (!quoted) return true; const q = s[0]; let j = 1; for (; j < s.length; j++) { if (s[j] === q) { if (q === "'" && s[j + 1] === "'") { j++; continue; } return true; } if (q === '"' && s[j] === '\\') j++; } return false; };
    if (first[0] === '[' || first[0] === '{' || /^[|>]/.test(first)) return first;
    let v = first;
    while (i < raw.length) {
      const l = raw[i];
      if (quoted && closed(v)) break;
      if (SPACE.test(l)) { if (quoted) { v += '\n'; i++; continue; } let j = i; while (j < raw.length && SPACE.test(raw[j])) j++; if (j < raw.length && ind(raw[j]) > parent && !quoted) { v += '\n'; i = j; continue; } break; }
      if (ind(l) <= parent || (!quoted && /^\s*#/.test(l))) break;
      const t = quoted ? l.trim() : stripComment(l).trim();
      if (!quoted && splitKey(t)) break;
      v += (v.endsWith('\n') ? '' : ' ') + t; i++;
    }
    return v;
  };
  if (raw.some((l) => /^\s*\t/.test(l) && !blank(l))) throw new YamlError('tab in the indentation (forbidden in YAML)');
  const block = (min: number): unknown => {
    skip();
    if (i >= raw.length) return null;
    const ci = ind(raw[i]);
    if (ci < min) return null;
    const t = raw[i].trimStart();
    if (isItem(t)) return seq(ci);
    // Value starting on the next line without being a mapping: scalar (folded or quoted)
    const s = stripComment(t).trim();
    if (!splitKey(s) && !/^[|>][+-]?\d*$/.test(s)) { const line = at(); i++; return scalarText(continued(s, ci - 1), line); }
    return map(ci);
  };
  const blockScalar = (head: string, parent: number): string => {
    const folded = head[0] === '>', keep = head.includes('+'), strip = head.includes('-');
    const lines: string[] = [];
    let base = -1;
    while (i < raw.length) {
      const l = raw[i];
      if (SPACE.test(l)) { lines.push(''); i++; continue; }
      const li = ind(l);
      if (li <= parent) break;
      if (base < 0) base = li;
      if (li < base) break;
      lines.push(l.slice(base)); i++;
    }
    while (lines.length && lines[lines.length - 1] === '' && !keep) lines.pop();
    let text = folded ? lines.reduce((acc, l, k) => (k === 0 ? l : l === '' ? acc + '\n' : acc.endsWith('\n') || /^\s/.test(l) ? acc + l : acc + ' ' + l), '') : lines.join('\n');
    if (!strip) text += '\n';
    return text;
  };
  const seq = (ci: number): unknown[] => {
    const out: unknown[] = [];
    for (;;) {
      skip();
      if (i >= raw.length) break;
      const li = ind(raw[i]), t = raw[i].trimStart();
      if (li !== ci || !isItem(t)) break;
      const rest = stripComment(t === '-' ? '' : t.slice(2)).trim(), line = at();
      if (!rest) { i++; out.push(block(ci + 1)); continue; }
      if (/^[|>][+-]?\d*$/.test(rest)) { i++; out.push(blockScalar(rest, ci)); continue; }
      const kv = rest[0] === '[' || rest[0] === '{' ? null : splitKey(rest);
      if (kv) { raw[i] = ' '.repeat(ci + 2) + t.slice(2); out.push(map(ci + 2)); continue; }
      i++; out.push(scalarText(continued(rest, ci), line));
    }
    return out;
  };
  const map = (ci: number): Record<string, unknown> => {
    const out: Record<string, unknown> = {};
    for (;;) {
      skip();
      if (i >= raw.length) break;
      const li = ind(raw[i]), t = raw[i].trimStart();
      if (li !== ci || isItem(t)) break;
      const line = at(), kv = splitKey(stripComment(t));
      if (!kv) throw new YamlError(`line ${line}: “key: value” expected`);
      i++;
      const [k, v] = kv;
      if (k === '<<') throw new YamlError(`line ${line}: “<<” merge not supported`);
      if (v === '') {
        skip();
        if (i < raw.length && (ind(raw[i]) > ci || (ind(raw[i]) === ci && isItem(raw[i].trimStart())))) out[k] = block(ind(raw[i]) > ci ? ci + 1 : ci);
        else out[k] = null;
      } else if (/^[|>][+-]?\d*$/.test(v)) out[k] = blockScalar(v, ci);
      else out[k] = scalarText(continued(v, ci), line);
    }
    return out;
  };
  skip();
  if (i >= raw.length) return undefined;
  const v = block(0);
  skip();
  if (i < raw.length) throw new YamlError(`line ${at()}: unexpected indentation`);
  return v;
}
