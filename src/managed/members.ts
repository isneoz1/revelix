// One member cut out of a decompiled class: Java, Kotlin-like and C# sources, without parsing the whole grammar.

/** Methods (or constructors) with this name in the source of a class, comments and annotations included. */
export function cutMembers(src: string, name: string): string[] {
  const out: string[] = [];
  // Each open brace: is it the body of a type, and, for a wanted member, where it starts
  const stack: { type: boolean; from: number }[] = [];
  let start = 0, head = '';
  const wanted = (h: string) => { const i = h.lastIndexOf('('); return i > 0 && new RegExp(`(?:^|[\\s>\\]*&])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*(?:<[^()]*>)?\\s*\\(`).test(h) && !/[=]/.test(h.slice(0, h.indexOf('('))); };
  const cut = (from: number, to: number) => { const l = src.slice(from, to).replace(/^(?:[ \t]*\r?\n)+/, ''); out.push(l.replace(/(?<!\s)\s+$/, '')); };
  for (let i = 0; i < src.length; i++) {
    const c = src[i], d = src[i + 1];
    if (c === '/' && d === '/') { const e = src.indexOf('\n', i); if (e < 0) break; i = e; head += '\n'; continue; }
    if (c === '/' && d === '*') { const e = src.indexOf('*/', i + 2); if (e < 0) break; i = e + 1; continue; }
    if (c === '"' && src.startsWith('"""', i)) { const e = src.indexOf('"""', i + 3); if (e < 0) break; i = e + 2; continue; }
    if (c === '"' || c === "'") { let e = i + 1; while (e < src.length && src[e] !== c && src[e] !== '\n') e += src[e] === '\\' ? 2 : 1; i = e; continue; }
    const at = stack[stack.length - 1], member = !at || at.type;
    if (c === '{') {
      const type = member && /\b(?:class|interface|enum|record|struct|@interface|namespace)\s/.test(head);
      stack.push({ type, from: member && !type && wanted(head) ? start : -1 });
      if (type || !member) { start = i + 1; } head = '';
      continue;
    }
    if (c === '}') { const s = stack.pop(); if (s && s.from >= 0) cut(s.from, i + 1); if (!stack.length || stack[stack.length - 1].type) start = i + 1; head = ''; continue; }
    if (c === ';') { if (member && wanted(head)) cut(start, i + 1); if (member) start = i + 1; head = ''; continue; }
    if (member) head += c;
  }
  return out;
}
