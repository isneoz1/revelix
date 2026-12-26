// Pseudo-C of firmware: the engine reads a register into a temporary, changes the temporary and writes it back, because
// the place is volatile. Here “uVar1 = PORTB; PORTB = uVar1 | 0x20;” becomes “PORTB |= 0x20;”, and a loop that waits for
// a bit becomes “while ((UCSR0A & 0x20) == 0) { }”. No access is moved, added or removed: a temporary is replaced by the
// read that the line just before gave it, and only when no path of the function can still need its value.

export interface FoldLine { text: string; addr?: number; /** Stands for an instruction that acts on the processor: nothing is folded across it. */ effect?: boolean }

/** Names the engine invents; a variable the user renamed is left alone. */
const TEMP = /^[a-z]{1,6}Var\d+$/;
const LEVEL: Record<string, number> = { '*': 10, '/': 10, '%': 10, '+': 9, '-': 9, '<<': 8, '>>': 8, '<': 7, '>': 7, '<=': 7, '>=': 7, '==': 6, '!=': 6, '&': 5, '^': 4, '|': 3, '&&': 2, '||': 1, '?': 0, ':': 0, ',': -1, '=': -2 };
const CAST = /^\(\s*(?:struct\s+|enum\s+|union\s+|unsigned\s+|signed\s+)*[A-Za-z_]\w*[\s*]*\)$/;
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Text with the contents of strings and character constants blanked, so that brackets and names in them do not count. */
function blank(t: string): string { return /["']/.test(t) ? t.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, (m) => m[0] + '_'.repeat(m.length - 2) + m[0]) : t; }
const openOf = (t: string, close: number): number => { let d = 0; for (let o = close; o >= 0; o--) { if (t[o] === ')' || t[o] === ']') d++; else if ((t[o] === '(' || t[o] === '[') && !--d) return o; } return -1; };
const closeOf = (t: string, open: number): number => { let d = 0; for (let o = open; o < t.length; o++) { if (t[o] === '(' || t[o] === '[') d++; else if ((t[o] === ')' || t[o] === ']') && !--d) return o; } return -1; };

/** Binary operators outside any parenthesis. */
function operators(t: string): { op: string; at: number }[] {
  const s = blank(t), out: { op: string; at: number }[] = []; let value = false;
  for (let i = 0; i < s.length;) {
    const c = s[i];
    if (c === '(' || c === '[') {
      const e = closeOf(s, i); if (e < 0) return out;
      // A cast is followed by its operand: what comes next is still the start of a value
      const after = s.slice(e + 1); value = c === '[' || !(CAST.test(s.slice(i, e + 1)) && !value && /^\s*(?:[\w(~!"']|[*&-](?!\s))/.test(after)); i = e + 1; continue;
    }
    if (/\s/.test(c)) { i++; continue; }
    if (s.startsWith('->', i)) { i += 2; continue; }
    const op = /^(?:<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%<>&^|?:,=])/.exec(s.slice(i))?.[0];
    if (op && value) { out.push({ op, at: i }); i += op.length; value = false; continue; }
    if (op || c === '~' || c === '!') { i += op?.length ?? 1; continue; }
    const w = /^[\w.$@"']+/.exec(s.slice(i))?.[0] ?? c; i += w.length; value = true;
  }
  return out;
}
/** Calls of an expression, casts and the engine's own pure functions aside: start of the arguments and end of the call. */
function calls(t: string): [number, number][] {
  return [...blank(t).matchAll(/\b(?!(?:if|while|switch|return|sizeof|for|(?:CONCAT|SUB|ZEXT|SEXT|CARRY|SCARRY|SBORROW|POPCOUNT|LZCOUNT|ABS|NAN)\d*)\b)[A-Za-z_]\w*\s*\(|\)\s*\(/g)].flatMap((m) => {
    // “(uint)(x)” is a cast, “(*f)(x)” is a call
    if (m[0][0] === ')' && CAST.test(t.slice(Math.max(0, openOf(t, m.index)), m.index + 1))) return [];
    const at = m.index + m[0].length, e = closeOf(t, at - 1); return [[at, e < 0 ? t.length : e] as [number, number]];
  });
}
const ones = (v: bigint): number => { let n = 0; for (; v; v &= v - 1n) n++; return n; };
const hex = (v: bigint): string => (v < 10n ? `${v}` : `0x${v.toString(16)}`);

/** Assignment of a whole expression to a register, in its shortest form. */
function assign(reg: string, value: string, size: number): string {
  // Bits cleared, then set again by a constant: only the second matters
  const again = /^(.+) & (0x[0-9a-f]+|\d+) \| (0x[0-9a-f]+|\d+)$/.exec(value);
  if (again && again[1] === reg && size > 0 && size <= 8) { const all = (1n << BigInt(size * 8)) - 1n; if (!(all & ~BigInt(again[2]) & ~BigInt(again[3]))) value = `${reg} | ${again[3]}`; }
  let l = operators(value);
  // “a | REG” is “REG | a”
  const z = l[l.length - 1];
  if (z && /^[|&^+]$/.test(z.op) && value.slice(z.at + 1).trim() === reg && l.every((x) => LEVEL[x.op] >= LEVEL[z.op])) { value = `${reg} ${z.op} ${value.slice(0, z.at).trim()}`; l = operators(value); }
  if (value.startsWith(reg) && l.length && /^\s*$/.test(value.slice(reg.length, l[0].at))) {
    const op = l[0].op, rest = value.slice(l[0].at + op.length).trim(), p = LEVEL[op];
    // “a | b | c” may lose its first operand, “a - b - c” may not
    const free = l.slice(1).every((x) => LEVEL[x.op] > p || (x.op === op && /^[|&^+*]$/.test(op)));
    if (/^(?:[-+|&^*]|<<|>>)$/.test(op) && free && rest) {
      const m = op === '&' ? /^(0x[0-9a-f]+|\d+)$/.exec(rest) : null;
      if (m && size > 0 && size <= 8) { const all = (1n << BigInt(size * 8)) - 1n, v = BigInt(m[1]) & all, not = all & ~v; if (not && (ones(not) < ones(v) || ones(not) === 1)) return `${reg} &= ~${hex(not)};`; }
      return `${reg} ${op}= ${rest};`;
    }
  }
  return `${reg} = ${value};`;
}

/** A statement and those that can follow it. */
interface Node { first: number; last: number; text: string; next: number[]; from: number }
interface Block { kind: 'if' | 'else' | 'do' | 'while' | 'for' | 'switch'; head: number; out: number[]; again: number[]; chain: number[]; all?: boolean; ever?: boolean }
/** Statements of a body and the ways through them; null when a line is not understood. */
function graph(lines: FoldLine[], from: number, to: number): Node[] | null {
  const l: Node[] = [];
  for (let i = from; i < to; i++) {
    const t = lines[i].text.trim(); if (!t || t.startsWith('//')) continue;
    if (t.startsWith('/*')) { while (i < to && !/\*\/\s*$/.test(lines[i].text)) i++; continue; }
    let j = i, s = t, d = 0; const count = (x: string) => { for (const c of blank(x)) if (c === '(' || c === '[') d++; else if (c === ')' || c === ']') d--; }; count(t);
    while ((d > 0 || !/[;{}]$|^(?:case\b.*|default|[A-Za-z_]\w*)\s*:$/.test(s)) && j + 1 < to) { j++; const u = lines[j].text.trim(); s += ` ${u}`; count(u); }
    l.push({ first: i, last: j, text: s, next: [], from: 0 }); i = j;
  }
  let open: number[] = []; const stack: Block[] = [], gotos: [number, string][] = [], labels = new Map<string, number>(); let closed: { head: number; chain: number[] } | null = null;
  const loop = (any: boolean) => { for (let k = stack.length - 1; k >= 0; k--) if (/^(?:do|while|for)$/.test(stack[k].kind) || (any && stack[k].kind === 'switch')) return stack[k]; return null; };
  /** What a single statement does to the flow: false when it never goes on to the next one. */
  const leave = (i: number, s: string): boolean | null => {
    const g = /^goto ([A-Za-z_]\w*);$/.exec(s); if (g) { gotos.push([i, g[1]]); return false; }
    if (s === 'break;' || s === 'continue;') { const b = loop(s === 'break;'); if (!b) return null; (s === 'break;' ? b.out : b.again).push(i); return false; }
    return /^return\b/.test(s) ? false : true;
  };
  for (let i = 0; i < l.length; i++) {
    let s = l[i].text; const enter = (p: number[]) => { for (const x of p) l[x].next.push(i); };
    let chain: number[] = [];
    if (closed && !/^else\b/.test(s)) { open = [...open, closed.head, ...closed.chain]; closed = null; }
    if (/^else\b/.test(s)) { if (!closed) return null; chain = [...closed.chain, ...open]; enter([closed.head]); closed = null; s = s.slice(4).trim(); if (s === '{') { stack.push({ kind: 'else', head: i, out: [], again: [], chain }); open = [i]; continue; } }
    else if (!s.startsWith('}')) enter(open);
    if (/^if \(.*\) \{$/.test(s)) { stack.push({ kind: 'if', head: i, out: [], again: [], chain }); open = [i]; continue; }
    if (s === 'do {') { stack.push({ kind: 'do', head: i, out: [], again: [], chain }); open = [i]; continue; }
    if (/^(?:while|for)\s*\(.*\) \{$/.test(s)) { stack.push({ kind: s.startsWith('for') ? 'for' : 'while', head: i, out: [], again: [], chain, ever: /^while\s*\(\s*true\s*\)|^for\s*\([^;]*;\s*;/.test(s) }); open = [i]; continue; }
    if (/^switch\s*\(.*\) \{$/.test(s)) { stack.push({ kind: 'switch', head: i, out: [], again: [], chain }); open = []; continue; }
    if (s.startsWith('}')) {
      const b = stack.pop(); if (!b) return null; const loopEnd = /^\} while\s*\(.*\);$/.test(s); if ((b.kind === 'do') !== loopEnd || (!loopEnd && s !== '}')) return null;
      enter(open);
      if (b.kind === 'do') { enter(b.again); l[i].next.push(b.head); open = [...(/^\} while\s*\(\s*true\s*\);$/.test(s) ? [] : [i]), ...b.out, ...b.chain]; }
      else if (b.kind === 'while' || b.kind === 'for') { l[i].next.push(b.head); for (const x of b.again) l[x].next.push(b.head); open = [...(b.ever ? [] : [b.head]), ...b.out, ...b.chain]; }
      else if (b.kind === 'switch') open = [i, ...b.out, ...(b.all ? [] : [b.head]), ...b.chain];
      else if (b.kind === 'else') open = [i, ...b.chain];
      else { closed = { head: b.head, chain: b.chain }; open = [i]; }
      continue;
    }
    const c = /^if (\(.*\)) ([^(]*;)$/.exec(s);
    if (c) { const k = leave(i, c[2]); if (k === null) return null; open = [i, ...chain]; continue; }
    const lab = /^(?:(case)\b.*|(default)|([A-Za-z_]\w*))\s*:$/.exec(s);
    if (lab) { if (lab[3]) labels.set(lab[3], i); else { const b = stack[stack.length - 1]; if (b?.kind !== 'switch') return null; l[b.head].next.push(i); if (lab[2]) b.all = true; } open = [i]; continue; }
    if (!s.endsWith(';')) return null;
    const k = leave(i, s); if (k === null) return null; open = [...(k ? [i] : []), ...chain];
  }
  if (stack.length) return null;
  for (const [i, n] of gotos) { const t = labels.get(n); if (t === undefined) return null; l[i].next.push(t); }
  for (const n of l) for (const x of new Set(n.next)) l[x].from++;
  return l;
}

/** How a statement uses a variable: does it need the value it had before, does it always give it a new one. */
interface Use { before: boolean; gives: boolean; at: number[]; sets: number[] }
function usage(text: string, v: string): Use {
  const s = blank(text), out: Use = { before: false, gives: false, at: [], sets: [] }; let sure = false; const fed: [number, number][] = [];
  if (!s.includes(v)) return out;
  for (const m of s.matchAll(new RegExp(`(?<![\\w.>])${v}(?!\\w)`, 'g'))) {
    const at = m.index, after = s.slice(at + v.length), ahead = s.slice(0, at);
    if (/^ = /.test(after) && (at === 0 || /(?:\(|, )$/.test(ahead) && !/^for\b/.test(s))) {
      out.sets.push(at);
      // Value needed by its own right side: taken before
      if (at === 0) { if (new RegExp(`(?<![\\w.>])${v}(?!\\w)`).test(after)) { out.before = true; for (const x of after.matchAll(new RegExp(`(?<![\\w.>])${v}(?!\\w)`, 'g'))) out.at.push(at + v.length + x.index); } out.gives = true; return out; }
      let d = 0, e = at; for (; e < s.length; e++) { if (s[e] === '(' || s[e] === '[') d++; else if (s[e] === ')' || s[e] === ']') { if (!d--) break; } else if (s[e] === ',' && !d) { fed.push([e, (() => { let q = e, z = 0; for (; q < s.length; q++) { if (s[q] === '(' || s[q] === '[') z++; else if ((s[q] === ')' || s[q] === ']') && !z--) break; } return q; })()]); break; } }
      if (!/&&|\|\||\?/.test(ahead)) sure = true;
      continue;
    }
    out.at.push(at); if (!fed.some(([a, b]) => at > a && at < b) && !sure) out.before = true;
  }
  out.gives = sure; return out;
}

/** What replaces a signed temporary: the type of the register says nothing about its sign. */
function signed(t: string, at: number, v: string, put: string, type: string, int: number): string {
  const size = /\blong ?long\b/.test(type) ? 8 : /\blong\b/.test(type) ? (int === 2 ? 4 : 8) : /\bint\b/.test(type) ? int : /\bshort\b/.test(type) ? 2 : 1, ahead = t.slice(0, at), after = t.slice(at + v.length), zero = "(?:0|'\\\\0')";
  const bit = (k: number, set: boolean) => `(${put} & ${hex(1n << BigInt(k))}) ${set ? '!=' : '=='} 0`;
  let m = size === int ? /^ << (0x[0-9a-f]+|\d+) < 0(?![\w.])/.exec(after) : null;
  if (m && /(?:\(|, |&& |\|\| )$/.test(ahead) && Number(m[1]) < size * 8) return `${ahead}${bit(size * 8 - 1 - Number(m[1]), true)}${after.slice(m[0].length)}`;
  m = size === int ? /^ << (0x[0-9a-f]+|\d+)(?=\)|,| &&| \|\||;)/.exec(after) : null;
  if (m && /-1 < $/.test(ahead) && Number(m[1]) < size * 8) return `${ahead.slice(0, -5)}${bit(size * 8 - 1 - Number(m[1]), false)}${after.slice(m[0].length)}`;
  m = new RegExp(`^ < ${zero}(?![\\w.])`).exec(after); if (m && /(?:\(|, |&& |\|\| )$/.test(ahead)) return `${ahead}${bit(size * 8 - 1, true)}${after.slice(m[0].length)}`;
  if (/(?:-1|'\\xff') < $/.test(ahead) && /^(?:\)|,| &&| \|\||;)/.test(after)) return `${ahead.replace(/(?:-1|'\\xff') < $/, '')}${bit(size * 8 - 1, false)}${after}`;
  const plain = /^ (?:&|\||\^|\+|-|\*|<<) /.test(after) || /^ (?:==|!=) (?:0x[0-9a-f]+|\d+|'(?:\\x[0-7][0-9a-f]|\\[0abtnvfr\\']|[ -~])')(?![\w.])/.test(after) || (/ [|^&+] $/.test(ahead) && /^[;)]/.test(after));
  return `${ahead}${plain ? put : `(${type})${/^[\w>.-]+$/.test(put) || put.startsWith('(') ? put : `(${put})`}`}${after}`;
}
/** “(x >> 5 & 1) != 0” says the same as “(x & 0x20) != 0”. */
const bitOf = (t: string, names: string): string => t.replace(new RegExp(`\\((?:\\((?:uchar|byte|char)\\)\\()?((?:${names})(?:\\._\\d+_\\d+_)?) >> (0x[0-9a-f]+|\\d+)\\)? & 1\\) (==|!=) (?:0|'\\\\0')(?![\\w.])`, 'g'), (m, r: string, k: string, o: string) => ((m.split('(').length === m.split(')').length) ? `(${r} & ${hex(1n << BigInt(k))}) ${o} 0` : m));
/** “0x1f - (0x1f - n)” is n: shifts by a variable amount on processors that count from the other end. */
export function undoubled(t: string): string {
  const RE = /(?<=^|[(,=<>&|^?:!\[]\s?|\breturn )(0x[0-9a-f]+|\d+)U? - \(\1U? - /g; if (!/(0x[0-9a-f]+|\d+)U? - \(\1U? - /.test(t)) return t;
  for (let m: RegExpExecArray | null; (m = RE.exec(t));) {
    const from = m.index + m[0].length; let i = from, depth = 1, low = false;
    for (; i < t.length && depth; i++) { const c = t[i]; if (c === '(' || c === '[') depth++; else if (c === ')' || c === ']') depth--; else if (depth === 1 && c === ' ' && !/^ [*/%] /.test(t.slice(i, i + 3)) && !/^[*/%] /.test(t.slice(i - 1, i + 1))) low = true; else if (c === '"') low = true; }
    if (depth || low || /^ [*/%] |^(?:->|[.[(])/.test(t.slice(i, i + 3))) continue;
    t = t.slice(0, m.index) + t.slice(from, i - 1) + t.slice(i); RE.lastIndex = m.index;
  }
  return t;
}
/**
 * Sign test after a shift, the shortest way to look at one bit on 32-bit processors: “x << 0x1f < 0” is bit 0 of x.
 * “wide”: names declared with 8 bytes, where the shift does not mean the same.
 */
export function bitTests(t: string, wide: RegExp | null): string {
  if (!t.includes('<< ') || !/ < 0|-1 < /.test(t)) return t;
  const X = '(\\*?(?:\\((?:[A-Za-z_][\\w ]*\\*?)\\))?\\*?[A-Za-z_]\\w*(?:(?:->|\\.)\\w+|\\[\\w+\\])*|\\*?\\((?:[^()]|\\([^()]*\\))*\\))', N = '(0x[0-9a-f]+|\\d+)', E = '(?=\\)|,| &&| \\|\\||;|$)', B = '(?<=[(!]|&& |\\|\\| |, |= |return )';
  const say = (all: string, x: string, k: string, set: boolean) => (Number(k) > 31 || Number(k) < 1 || wide?.test(x) || /^\(\s*(?:u?int|u?char|u?short|undefined\d?)\s*\)$/.test(x) ? all : `(${x} & ${hex(1n << BigInt(31 - Number(k)))}) ${set ? '!=' : '=='} 0`);
  return t.replace(new RegExp(`${B}(?:\\(int\\)\\(${X} << ${N}\\)|${X} << ${N}) < 0${E}`, 'g'), (m, a, b, c, d) => say(m, a ?? c, b ?? d, true))
    .replace(new RegExp(`${B}-1 < (?:\\(int\\)\\(${X} << ${N}\\)|${X} << ${N})${E}`, 'g'), (m, a, b, c, d) => say(m, a ?? c, b ?? d, false));
}

/** First line of the body, after the declarations and the empty line that ends them; a function without variables has neither. */
function bodyOf(lines: FoldLine[], open: number, end: number): number {
  let i = open + 1; while (i < end && /^\s*[A-Za-z_][^=()]*;$/.test(lines[i].text) && !/^\s*(?:return|goto|break|continue)\b/.test(lines[i].text)) i++;
  while (i < end && lines[i].text.trim()) { if (!/^\s*(?:[A-Za-z_][\w ]*[ *]+\(?\*|\/\*|\()/.test(lines[i].text) && !/[,;]$/.test(lines[i].text)) return open + 1; i++; }
  return i < end ? i : open + 1;
}
/**
 * Folds the lines of one function in place. “registers”: names and sizes of the fixed places the hardware shares with
 * the program; “int”: bytes of an int. Returns the variables that no longer exist.
 */
export function foldRegisters(lines: FoldLine[], registers: Map<string, number>, int: number, moved?: (from: FoldLine, to: FoldLine) => void): string[] {
  const open = lines.findIndex((l) => l.text === '{'); if (open < 0 || !registers.size) return [];
  let end = lines.length; while (end > open && lines[end - 1].text !== '}') end--; end--;
  // Declarations, then an empty line, then the body
  const body = bodyOf(lines, open, end);
  const types = new Map<string, string>(); for (let i = open + 1; i < body; i++) { const m = /^\s*([A-Za-z_][\w ]*?) ([a-z]{1,6}Var\d+);$/.exec(lines[i].text); if (m && TEMP.test(m[2])) types.set(m[2], m[1]); }
  const l = graph(lines, body, end); if (!l) return [];
  const names = [...registers.keys()].sort((a, b) => b.length - a.length).map(esc).join('|'), part = '(?:\\._\\d+_\\d+_)?';
  const REG = new RegExp(`(?<![\\w.>])(?:${names})${part}(?![\\w(\\[]|->)`, 'g'), ONE = new RegExp(`^(?:${names})${part}$`);
  const regs = (t: string) => [...blank(t).matchAll(REG)].map((m) => m[0]), sizeOf = (r: string) => { const m = /^(.*?)\._\d+_(\d+)_$/.exec(r); return m ? Number(m[2]) : registers.get(r) ?? 0; };
  /** Is what follows only evaluated once this part is done? True when the two sides meet at a “&&” or a “||”. */
  const before = (t: string, from: number, to: number): boolean => {
    const s = blank(t); let d = 0, low = 0, at = Infinity;
    for (let i = from; i < to; i++) { if (s[i] === '(' || s[i] === '[') d++; else if (s[i] === ')' || s[i] === ']') { d--; if (d < low) { low = d; at = Infinity; } } else if ((s.startsWith('&&', i) || s.startsWith('||', i)) && d === low) { at = d; i++; } }
    return at === low;
  };
  /** Register an expression reads, once, with constants around it at most. */
  const read = (e: string): string | null => { const r = regs(e); return r.length === 1 && !calls(e).length && !/[A-Za-z_]\w*|["']/.test(blank(e).replace(r[0], '').replace(/\b0x[0-9a-f]+\b|\(\s*(?:u?(?:char|short|int|long|longlong)|byte|word|dword|bool|undefined\d?)\s*\)/g, '')) ? r[0] : null; };
  const same = (n: Node, t: string): boolean => {
    // Edits stay inside one line: the statement is found again from its lines
    if (n.first === n.last) { lines[n.first].text = /^\s*/.exec(lines[n.first].text)![0] + t; n.text = t; return true; }
    const parts: string[] = []; for (let i = n.first; i <= n.last; i++) parts.push(lines[i].text.trim());
    let a = 0; while (a < t.length && t[a] === n.text[a]) a++; let z = 0; while (z < t.length - a && z < n.text.length - a && t[t.length - 1 - z] === n.text[n.text.length - 1 - z]) z++;
    for (let i = 0, at = 0; i < parts.length; at += parts[i].length + 1, i++) if (a >= at && n.text.length - z <= at + parts[i].length) { lines[n.first + i].text = /^\s*/.exec(lines[n.first + i].text)![0] + parts[i].slice(0, a - at) + t.slice(a, t.length - z) + parts[i].slice(n.text.length - z - at); n.text = t; return true; }
    return false;
  };
  /** Statements that mention each variable, and how. */
  const where = new Map<string, Map<number, Use>>(); l.forEach((n, i) => { for (const [v] of n.text.matchAll(/\b[a-z]{1,6}Var\d+\b/g)) if (types.has(v)) { let m = where.get(v); if (!m) where.set(v, (m = new Map())); if (!m.has(i)) m.set(i, usage(n.text, v)); } });
  const gone = new Set<number>(), again = (i: number) => { for (const m of where.values()) m.delete(i); if (!gone.has(i)) for (const [v] of l[i].text.matchAll(/\b[a-z]{1,6}Var\d+\b/g)) where.get(v)?.set(i, usage(l[i].text, v)); };
  /** Can a path after this statement still read the value? */
  const alive = (i: number, v: string): boolean => { const u = where.get(v)!, seen = new Uint8Array(l.length), todo = [...l[i].next]; while (todo.length) { const x = todo.pop()!; if (seen[x]) continue; seen[x] = 1; const k = u.get(x); if (k?.before) return true; if (!k?.gives) todo.push(...l[x].next); } return false; };
  /** Puts the read of a register in the place of the variable; null when the order of the accesses would change. */
  const put = (t: string, start: number, at: number, v: string, e: string): string | null => {
    const ahead = t.slice(start, at), c = calls(t).filter(([, y]) => y > start), atom = ONE.test(e), type = types.get(v) ?? '';
    if (/&&|\|\||\?/.test(blank(ahead)) || regs(ahead).length || /^(?:\[|\.)/.test(t.slice(at + v.length)) || /(?:^|[(,=!&|<>+*~-] ?)[&*]$/.test(ahead) || c.some(([x, y]) => (x <= at ? y < at : !/&&|\|\|/.test(blank(t.slice(at, x)))))) return null;
    // Arguments are evaluated in no fixed order: the value must be the only thing that matters in the call
    if (c.some(([x, y]) => at >= x && at < y && calls(t.slice(x, y)).length)) return null;
    const x = atom ? e : `(${e})`; return /^(?:char|short|int|long|longlong|long long)$/.test(type) ? signed(t, at, v, x, type, int) : `${t.slice(0, at)}${x}${t.slice(at + v.length)}`;
  };
  for (const [v, u] of where) {
    // “(uVar1 = REG, (uVar1 & 1) == 0)”
    for (const i of [...u.keys()]) for (let k = 0; k < (u.get(i)?.sets.length ?? 0); k++) {
      const t = l[i].text, a = u.get(i)!.sets[k]; if (a === 0) continue;
      const s = blank(t); let d = 0, e = a; while (e < s.length && !(s[e] === ',' && !d)) { if (s[e] === '(' || s[e] === '[') d++; else if (s[e] === ')' || s[e] === ']') { if (!d--) break; } e++; }
      if (s[e] !== ',') continue; let z = e + 1; for (d = 0; z < s.length; z++) { if (s[z] === '(' || s[z] === '[') d++; else if ((s[z] === ')' || s[z] === ']') && !d--) break; }
      const value = t.slice(a + v.length + 3, e), inner = u.get(i)!.at.filter((x) => x > e && x < z); if (!read(value) || inner.length !== 1 || u.get(i)!.at.some((x) => x > z) || alive(i, v)) continue;
      const r = put(t, e + 2, inner[0], v, value); if (r === null || !same(l[i], t.slice(0, a) + r.slice(e + 2))) continue;
      again(i); k = -1;
    }
    const head = `${v} = `;
    for (const i of [...u.keys()].sort((a, b) => b - a)) {
      const m = l[i].text.startsWith(head) ? /^\w+ = (.*);$/.exec(l[i].text) : null; if (!m || gone.has(i) || l[i].first !== l[i].last || !read(m[1])) continue;
      // The next statement still there, reached from here only
      let j = i + 1; while (j < l.length && l[j].from === 1 && l[j - 1].next.includes(j) && gone.has(j)) j++;
      if (j >= l.length || l[j].from !== 1 || !l[j - 1].next.includes(j) || lines.slice(l[i].last + 1, l[j].first).some((x) => x.effect)) continue;
      const w = usage(l[j].text, v), t = l[j].text; if (w.at.length !== 1 || !w.before || /^(?:for|while|do)\b/.test(t) || (!(/^\w+ = /.test(t) && w.gives) && alive(j, v))) continue;
      const g = new RegExp(`^((?:${names})${part}) = (.*);$`).exec(t); let r: string | null;
      if (g) { r = null; if (!calls(g[2]).length && !regs(g[2]).length) { const e = g[2] === v ? m[1] : put(g[2], 0, w.at[0] - g[1].length - 3, v, m[1]); if (e) r = g[1] === read(m[1]) ? assign(g[1], e, sizeOf(g[1])) : `${g[1]} = ${e};`; } }
      else {
        r = put(t, 0, w.at[0], v, m[1]);
        // Another register may follow, once this one has been read
        if (r !== null && regs(r).length !== 1 && ![...blank(t).matchAll(REG)].every((x) => x.index > w.at[0] && before(t, w.at[0] + v.length, x.index))) r = null;
      }
      if (r === null || !same(l[j], r)) continue;
      moved?.(lines[l[i].first], lines[l[j].first]); gone.add(i); again(i); again(j);
    }
  }
  const rest = l.filter((_, i) => !gone.has(i)), drop = new Set([...gone].map((i) => l[i].first));
  for (const n of rest) {
    const t = bitOf(n.text, names); if (t !== n.text) same(n, t);
    // Registers the engine does not read through a temporary
    const g = new RegExp(`^((?:${names})${part}) = (.*);$`).exec(n.text); if (g && regs(g[2]).join() === g[1] && !calls(g[2]).length) { const s = assign(g[1], g[2], sizeOf(g[1])); if (s !== n.text) same(n, s); }
  }
  // “do { } while (c);” waits: the same as “while (c) { }”
  for (let i = 0; i + 1 < rest.length; i++) { const n = rest[i + 1], m = /^\} while \((.*)\);$/.exec(n.text); if (rest[i].text !== 'do {' || !m || n.first !== n.last || !regs(m[1]).length) continue; same(n, `while (${m[1]}) { }`); moved?.(lines[rest[i].first], lines[n.first]); drop.add(rest[i].first); }
  for (let i = 0; i + 1 < rest.length; i++) { const n = rest[i]; if (n.first !== n.last || !/^while \(.*\) \{$/.test(n.text) || rest[i + 1].text !== '}' || !regs(n.text).length) continue; same(n, `${n.text} }`); drop.add(rest[i + 1].first); }
  for (let i = lines.length - 1; i >= 0; i--) if (drop.has(i)) lines.splice(i, 1);
  return dropUnused(lines, (n) => types.has(n));
}

/** Removes the declarations of variables the body no longer mentions. */
export function dropUnused(lines: FoldLine[], which: (name: string) => boolean): string[] {
  const open = lines.findIndex((l) => l.text === '{'); if (open < 0) return [];
  const body = bodyOf(lines, open, lines.length);
  const gone: string[] = [], text = lines.slice(body).map((l) => l.text).join('\n');
  for (let i = body - 1; i > open; i--) { const m = /^\s*[A-Za-z_][\w\s*]*?[\s*]([A-Za-z_]\w*);$/.exec(lines[i].text); if (m && which(m[1]) && !new RegExp(`(?<![\\w.>])${m[1]}(?!\\w)`).test(text)) { lines.splice(i, 1); gone.push(m[1]); } }
  // No declaration left: no empty line either
  if (gone.length && lines[open + 1]?.text === '') lines.splice(open + 1, 1);
  return gone;
}
