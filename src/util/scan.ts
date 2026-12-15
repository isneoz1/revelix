// Linear-time scans: what some backtracking-prone regular expressions compute, without their worst case on hostile
// input (a long run with many starting points, each rescanning the rest of its line or run). Each function says which
// expression it stands for and gives the same answers.

/** What String.prototype.match and test-style callers accept in place of a regular expression (a RegExp is one). */
export interface Matcher { [Symbol.match](s: string): RegExpMatchArray | null; test(s: string): boolean }

/** A Matcher computed by a function, which returns what `s.match(re)` would. */
export const matcher = (f: (s: string) => RegExpMatchArray | null): Matcher => ({ [Symbol.match]: f, test: (s: string) => f(s) !== null });

/** The array `s.match(re)` returns: the whole match, its groups (undefined when not taking part), its index, the input. */
export function matchAt(input: string, index: number, whole: string, ...groups: (string | undefined)[]): RegExpMatchArray {
  const m = [whole, ...groups] as unknown as RegExpMatchArray;
  m.index = index;
  m.input = input;
  return m;
}

/**
 * True when a match of `a` is followed by a match of `b`, with between them a run of at least `min` characters of a
 * class given by `gap` (a sticky expression matching the longest run of it, such as the dot followed by a star):
 * what /A G{min,} B/ tests. Within one run only its first `a` can matter, and `b` is searched again only once passed.
 * `a` and `b` must be global.
 */
export function followedBy(t: string, a: RegExp, b: RegExp, gap: RegExp, min = 0): boolean {
  let hit: RegExpExecArray | null | undefined, end = -1;
  a.lastIndex = 0;
  for (let m: RegExpExecArray | null; (m = a.exec(t)); ) {
    if (!m[0]) { a.lastIndex++; continue; }
    const from = m.index + m[0].length;
    if (from <= end) continue;
    gap.lastIndex = from;
    end = from + (gap.exec(t)?.[0].length ?? 0);
    if (hit === undefined || (hit !== null && hit.index < from + min)) { b.lastIndex = from + min; hit = b.exec(t); }
    if (!hit) return false;
    if (hit.index <= end) return true;
  }
  return false;
}

/**
 * Each match of /HEAD G*? TAIL/g in order, G being a character class given by `gap` (a sticky expression matching the
 * longest run of it): the matches a global search visits, in linear time. A head whose run of G holds no tail fails,
 * and so do the later heads whose run ends at the same place. `head` and `tail` must be global.
 */
export function* lazyMatches(t: string, head: RegExp, gap: RegExp, tail: RegExp): Generator<{ index: number; end: number; tail: RegExpExecArray }> {
  let dead = -1, hit: RegExpExecArray | null | undefined;
  head.lastIndex = 0;
  for (let m: RegExpExecArray | null; (m = head.exec(t)); ) {
    if (!m[0]) { head.lastIndex++; continue; }
    const from = m.index + m[0].length;
    if (from <= dead) { head.lastIndex = m.index + 1; continue; }
    gap.lastIndex = from;
    const end = from + (gap.exec(t)?.[0].length ?? 0);
    if (hit === undefined || (hit !== null && hit.index < from)) { tail.lastIndex = from; hit = tail.exec(t); }
    if (!hit) return;
    if (hit.index > end) { dead = end; head.lastIndex = m.index + 1; continue; }
    const e = hit.index + hit[0].length;
    yield { index: m.index, end: e, tail: hit };
    head.lastIndex = Math.max(e, m.index + 1);
    hit = undefined;
  }
}

/**
 * The first match of `full` (sticky) found at a match of `start` (global), trying one start per run: `run` (sticky)
 * matches the stretch the pattern extends over from a start to its end, so that all starts of a stretch share the
 * outcome of the first one, which has the most room. What searching the pattern finds when that holds.
 */
export function firstPerRun(t: string, start: RegExp, run: RegExp, full: RegExp): RegExpExecArray | null {
  start.lastIndex = 0;
  for (let m: RegExpExecArray | null; (m = start.exec(t)); ) {
    full.lastIndex = m.index;
    const r = full.exec(t);
    if (r) return r;
    run.lastIndex = m.index;
    start.lastIndex = Math.max(start.lastIndex, m.index + 1, m.index + (run.exec(t)?.[0].length ?? 0));
  }
  return null;
}

/**
 * What s.replace(/OPEN([^C]+)C/g, f) gives for a literal opening text and one closing character C (not in OPEN), in
 * linear time: the inner text ends at the first C, and an opening that reaches no C leaves none after it.
 */
export function replaceDelimited(s: string, open: string, close: string, f: (m: string, inner: string) => string): string {
  let out = '', p = 0;
  for (let i = s.indexOf(open); i >= 0; ) {
    const j = s.indexOf(close, i + open.length);
    if (j < 0) break;
    if (j === i + open.length) { i = s.indexOf(open, i + 1); continue; }
    out += s.slice(p, i) + f(s.slice(i, j + 1), s.slice(i + open.length, j));
    p = j + 1;
    i = s.indexOf(open, p);
  }
  return out + s.slice(p);
}

/** What /A.*Z$/ tests for literal texts A and Z (no flags), in linear time: A on the last line, Z ending the text after it. */
export function endsAfter(s: string, a: string, z: string): boolean {
  if (!s.endsWith(z)) return false;
  const line = /(?<!.).*$/.exec(s)!, i = line[0].indexOf(a);
  return i >= 0 && line.index + i + a.length <= s.length - z.length;
}

/** The lines of a text as the regular-expression dot sees them (\n, \r, U+2028 and U+2029 end a line), each followed by its separator: lines at even indices, separators at odd ones. */
export const splitLines = (s: string): string[] => s.split(/((?!.)[\s\S])/);

/**
 * What s.replace(/X.*$/, '') gives for literal texts X (no flags), in linear time: the text cut at the first X of its
 * last line (the dot stops at line ends and $ is the end of the text). With `space`, the blank run before that X goes
 * too, line ends included: what /\s*X.*$/ cuts.
 */
export function cutTail(s: string, xs: string | string[], space = false): string {
  const last = /(?<!.).*$/.exec(s)!.index;
  let i = Infinity;
  for (const x of typeof xs === 'string' ? [xs] : xs) { const j = s.indexOf(x, last); if (j >= 0 && j < i) i = j; }
  if (i === Infinity) return s;
  if (space) while (i > 0 && /\s/.test(s[i - 1])) i--;
  return s.slice(0, i);
}

/** `find(from)` (a position, or Infinity for none) remembered while `from` does not decrease: an answer is reused until `from` passes it. */
export function forward(find: (from: number) => number): (from: number) => number {
  let hit = -1;
  return (from) => (hit >= from ? hit : (hit = find(from)));
}
/** The first `x` at or after a position (Infinity: none), for positions that do not decrease. */
export const nextOf = (s: string, x: string): ((from: number) => number) => forward((f) => { const i = s.indexOf(x, f); return i < 0 ? Infinity : i; });
/** The first line end (\n, \r, U+2028, U+2029) at or after a position (Infinity: none), for positions that do not decrease. */
export const nextBreak = (s: string): ((from: number) => number) => { const re = /(?!.)[\s\S]/g; return forward((f) => { re.lastIndex = f; const m = re.exec(s); return m ? m.index : Infinity; }); };
