// Minimal and lenient XML parser (no external entities or DTD: no XXE possible).

export interface XNode {
  name: string;
  attrs: Record<string, string>;
  children: XNode[];
  text: string;
}

const ENT: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
export function unescapeXml(s: string): string {
  if (!s.includes('&')) return s;
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (m, e: string) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return ENT[e] ?? m;
  });
}
export function escapeXml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}
/**
 * Each text between `open` and the next `close` (both left out), left to right, in one pass. A lazy expression
 * (open[\s\S]*?close) would read the rest of the text again for every `open` left without its `close`; here, once a
 * `close` is missing, no later block can end either and the scan stops.
 */
export function* blocks(s: string, open: string, close: string): Generator<string> {
  for (let a = s.indexOf(open); a >= 0; ) {
    const e = s.indexOf(close, a + open.length);
    if (e < 0) return;
    yield s.slice(a + open.length, e);
    a = s.indexOf(open, e + close.length);
  }
}
/** Text with every tag (“<” up to the next “>”) replaced by `by`, in one pass: a regular expression would rescan a long run of “<” without “>” once per character. */
export function stripTags(s: string, by = ' '): string {
  let out = '', p = 0;
  for (let lt = s.indexOf('<'); lt >= 0; ) {
    const gt = s.indexOf('>', lt + 1);
    if (gt < 0) break;
    if (gt === lt + 1) { lt = s.indexOf('<', lt + 1); continue; } // “<>” is not a tag (/<[^>]+>/ needs one character)
    out += s.slice(p, lt) + by;
    p = gt + 1;
    lt = s.indexOf('<', p);
  }
  return out + s.slice(p);
}

/** The root element of a document (its first top-level element), or the “#document” node when it has none. */
export function parseXml(src: string, maxNodes = 2_000_000): XNode {
  const root = parseXmlDocument(src, maxNodes);
  return root.children.find((c) => c.name) ?? root;
}
/** The whole document: a “#document” node holding every top-level element (a fragment may have several). */
export function parseXmlDocument(src: string, maxNodes = 2_000_000): XNode {
  if (src.charCodeAt(0) === 0xfeff) src = src.slice(1);
  const root: XNode = { name: '#document', attrs: {}, children: [], text: '' };
  const stack: XNode[] = [root];
  let i = 0, count = 0;
  const n = src.length;
  while (i < n) {
    const lt = src.indexOf('<', i);
    const top = stack[stack.length - 1];
    if (lt < 0) { top.text += unescapeXml(src.slice(i)); break; }
    if (lt > i) top.text += unescapeXml(src.slice(i, lt));
    if (src.startsWith('<!--', lt)) { const e = src.indexOf('-->', lt + 4); i = e < 0 ? n : e + 3; continue; }
    if (src.startsWith('<![CDATA[', lt)) { const e = src.indexOf(']]>', lt + 9); top.text += src.slice(lt + 9, e < 0 ? n : e); i = e < 0 ? n : e + 3; continue; }
    if (src[lt + 1] === '?') { const e = src.indexOf('?>', lt + 2); i = e < 0 ? n : e + 2; continue; }
    if (src[lt + 1] === '!') {
      // DOCTYPE: skipped, internal subset included
      let d = 0, j = lt + 2;
      for (; j < n; j++) { const c = src[j]; if (c === '[') d++; else if (c === ']') d--; else if (c === '>' && d <= 0) break; }
      i = j + 1; continue;
    }
    if (src[lt + 1] === '/') {
      const e = src.indexOf('>', lt + 2);
      const name = src.slice(lt + 2, e < 0 ? n : e).trim();
      for (let k = stack.length - 1; k > 0; k--) if (stack[k].name === name) { stack.length = k; break; }
      i = e < 0 ? n : e + 1;
      continue;
    }
    let j = lt + 1;
    while (j < n && !/[\s/>]/.test(src[j])) j++;
    const node: XNode = { name: src.slice(lt + 1, j), attrs: {}, children: [], text: '' };
    if (++count > maxNodes) throw new Error('XML: too many nodes');
    let selfClose = false;
    for (;;) {
      while (j < n && /\s/.test(src[j])) j++;
      if (j >= n) break;
      if (src[j] === '>') { j++; break; }
      if (src[j] === '/') { selfClose = true; j++; continue; }
      const s = j;
      while (j < n && !/[\s=/>]/.test(src[j])) j++;
      const key = src.slice(s, j);
      while (j < n && /\s/.test(src[j])) j++;
      let val = '';
      if (src[j] === '=') {
        j++;
        while (j < n && /\s/.test(src[j])) j++;
        const q = src[j];
        if (q === '"' || q === "'") { const e = src.indexOf(q, j + 1); val = unescapeXml(src.slice(j + 1, e < 0 ? n : e)); j = e < 0 ? n : e + 1; }
        else { const s2 = j; while (j < n && !/[\s>]/.test(src[j])) j++; val = src.slice(s2, j); }
      }
      if (key) node.attrs[key] = val; else j++;
    }
    top.children.push(node);
    if (!selfClose) stack.push(node);
    i = j;
  }
  return root;
}

export const child = (n: XNode | undefined, name: string): XNode | undefined => n?.children.find((c) => c.name === name);
export const childrenOf = (n: XNode | undefined, name: string): XNode[] => n?.children.filter((c) => c.name === name) ?? [];
export function* walkXml(n: XNode): Generator<XNode> { yield n; for (const c of n.children) yield* walkXml(c); }

export function toXml(n: XNode, indent = ''): string {
  const at = Object.entries(n.attrs).map(([k, v]) => ` ${k}="${escapeXml(v)}"`).join('');
  const t = n.text.trim();
  if (!n.children.length && !t) return `${indent}<${n.name}${at}/>`;
  if (!n.children.length) return `${indent}<${n.name}${at}>${escapeXml(t)}</${n.name}>`;
  return `${indent}<${n.name}${at}>${t ? escapeXml(t) : ''}\n${n.children.map((c) => toXml(c, indent + '  ')).join('\n')}\n${indent}</${n.name}>`;
}
