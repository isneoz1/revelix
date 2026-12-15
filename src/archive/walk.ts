// What a directory walk of an image leaves out, for the notes of its archive (nothing left out in silence): directories
// beyond the reader's depth bound, links back to a directory already walked (a damaged or hostile image looping back,
// which without this check could also fan out without end), directories not walked once the entry bound is reached,
// entries of kinds the reader does not list.
import { plural } from '../util/cut.ts';

export class WalkGaps {
  deep = 0;
  loops = 0;
  full = 0;
  other = 0;
  readonly maxDepth: number;
  readonly maxEntries: number;
  constructor(maxDepth: number, maxEntries = Infinity) { this.maxDepth = maxDepth; this.maxEntries = maxEntries; }
  /** Whether a directory at `depth` is walked, `listed` entries being listed already; a refusal is counted. */
  enter(depth: number, listed = 0): boolean {
    if (depth > this.maxDepth) { this.deep++; return false; }
    if (listed > this.maxEntries) { this.full++; return false; }
    return true;
  }
  /** Whether `id` was walked already (counted as a loop); if not, it is marked as walked. */
  again<T>(seen: Set<T>, id: T): boolean {
    if (seen.has(id)) { this.loops++; return true; }
    seen.add(id);
    return false;
  }
  /** The sentences for the notes of the archive; `other` names the kinds of entries that are not listed. */
  notes(other = 'special files (devices, sockets, FIFOs)'): string[] {
    const r: string[] = [];
    if (this.deep) r.push(`${plural(this.deep, 'directory', 'directories')} deeper than ${this.maxDepth} levels not walked`);
    if (this.loops) r.push(`${plural(this.loops, 'link')} back to a directory already walked (damaged image looping back): not followed`);
    if (this.full) r.push(`${plural(this.full, 'directory', 'directories')} not walked: more than ${this.maxEntries.toLocaleString('en-US')} entries listed (memory bound)`);
    if (this.other) r.push(`${plural(this.other, 'entry', 'entries')} not listed: ${other}`);
    return r;
  }
}
