// Cuts that say so: a list, a text or a tally shortened for the output carries the count of what was left out, so
// nothing is dropped in silence.

/** A list of at most `n` items; beyond, `{ first, not_shown }` (the first `n` items and the count of the others). */
export const cutList = <T>(l: T[], n: number): T[] | { first: T[]; not_shown: number } => (l.length > n ? { first: l.slice(0, n), not_shown: l.length - n } : l);

/** A text of at most `n` characters; beyond, its start followed by “… (+N characters)”. */
export function cutText(s: string, n: number): string;
export function cutText(s: string | undefined, n: number): string | undefined;
export function cutText(s: string | undefined | null, n: number): string | undefined | null;
export function cutText(s: string | undefined | null, n: number): string | undefined | null {
  return typeof s === 'string' && s.length > n ? `${s.slice(0, n)}… (+${s.length - n} characters)` : s;
}

/** The `n` largest counts of a tally, largest first; beyond, one more entry “(N other values)” holding their total. */
export function topCounts(m: Iterable<[string, number]>, n: number): Record<string, number> {
  const l = [...m].sort((a, b) => b[1] - a[1]), o: Record<string, number> = Object.fromEntries(l.slice(0, n));
  if (l.length > n) o[`(${l.length - n} other values)`] = l.slice(n).reduce((s, x) => s + x[1], 0);
  return o;
}

/** The sentence that states a cap on the items examined: “N <what> beyond the first M not examined”, or nothing. */
export const capNote = (total: number, max: number, what: string): string[] => (total > max ? [`${total - max} ${what} beyond the first ${max} not examined`] : []);
/** Count with its noun in the right number: plural(1, 'file') → “1 file”, plural(3, 'entry', 'entries') → “3 entries”. */
export const plural = (n: number | bigint, one: string, many = `${one}s`): string => `${n} ${Number(n) === 1 ? one : many}`;
