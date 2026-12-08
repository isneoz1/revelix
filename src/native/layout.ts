// Fine layout of executables: overlay of a PE (what follows the image), function starts and data in code
// of a Mach-O, chains of the x64 unwind table of a PE. Read only; every anomaly is stated.
import { createHash } from 'node:crypto';
import { entropy, hex } from '../util/bin.ts';
import { identify } from '../formats/identify.ts';
import type { Pe } from '../formats/pe.ts';
import type { MachO } from '../formats/macho.ts';
import { plural } from '../util/cut.ts';

/**
 * Overlay of a PE: end of the image = max(SizeOfHeaders, PointerToRawData + SizeOfRawData of each section that has
 *  bytes); the certificate table (security directory, as a file offset) is separated from the rest; each
 *  other range receives its hash, its entropy (over 4,096 bytes), its first 16 bytes and its recognized format.
 */
export function peOverlay(file: Buffer, pe: Pe): any {
  const align = (v: number) => (pe.fileAlign >= 0x200 ? v - (v % 0x200) : v);
  const sections = pe.sections.map((s) => ({ name: s.name, pointer: hex(s.raw), loader_pointer: hex(align(s.raw)), raw_size: s.rsize, end: hex(s.raw + s.rsize), counted: s.rsize > 0 && s.raw > 0 ? 'yes' : 'no (empty or uninitialized)' }));
  const end = Math.max(pe.headerSize, ...pe.sections.filter((s) => s.rsize > 0 && s.raw > 0).map((s) => s.raw + s.rsize));
  const base = { file_size: file.length, image_end: hex(end), sections };
  if (end >= file.length) return { ...base, present: false, note: end > file.length ? `image declared longer than the file (${plural(end - file.length, 'byte')} missing)` : 'no byte after the image' };
  const sec = pe.dirs[4], ranges: { off: number; size: number }[] = [];
  let cert: any;
  // Certificate table: only if it fits in the overlay and in the file
  if (sec?.size && sec.rva >= end && sec.rva + sec.size <= file.length) {
    cert = { offset: hex(sec.rva), size: sec.size };
    if (sec.rva > end) ranges.push({ off: end, size: sec.rva - end });
    if (sec.rva + sec.size < file.length) ranges.push({ off: sec.rva + sec.size, size: file.length - sec.rva - sec.size });
  } else ranges.push({ off: end, size: file.length - end });
  const notes: string[] = [];
  if (sec?.size && !cert) notes.push(sec.rva < end ? 'security directory declared before the end of the image (outside the overlay)' : 'security directory overflowing the file: ignored for the splitting');
  const rangeList = ranges.map((r) => {
    const d = file.subarray(r.off, r.off + r.size), id = identify(d.subarray(0, 1 << 20), '');
    return { offset: hex(r.off), size: r.size, sha256: createHash('sha256').update(d).digest('hex'), entropy_4k: Math.round(entropy(d.subarray(0, 4096)) * 1000) / 1000, start: d.subarray(0, 16).toString('hex'), ...(id.category !== 'unknown' && id.type !== 'data' ? { format: id.desc } : {}) };
  });
  return { ...base, present: true, overlay_size: file.length - end, ...(cert ? { certificate_table: cert } : {}), other_ranges: rangeList, ...(notes.length ? { notes: notes } : {}) };
}

const DIC_KIND: Record<number, string> = { 1: 'data', 2: '8-bit jump table', 3: '16-bit jump table', 4: '32-bit jump table', 5: '32-bit absolute jump table' };
/**
 * LC_FUNCTION_STARTS and LC_DATA_IN_CODE: addresses of function starts, data ranges in the middle of the code and
 *  function that contains them; anomalies (duplicate command, table outside __LINKEDIT, truncated ULEB128, address outside
 *  the code, range leaving its section). A missing command is an observed absence.
 */
export function machoFunctionStarts(m: MachO, fmt: (a: number) => string): { starts: any[]; dataInCode: any[]; summary: any; anomalies: string[] } {
  const anomalies: string[] = [], le = m.segments.find((s) => s.name === '__LINKEDIT'), text = m.segments.find((s) => s.name === '__TEXT');
  const inLe = (t?: { off: number; size: number }) => !t || !le || (t.off >= le.off && t.off + t.size <= le.off + le.fsize);
  const fs = m.linkTables.fstarts, dic = m.linkTables.dic;
  if (fs && fs.count > 1) anomalies.push(`LC_FUNCTION_STARTS present ${plural(fs.count, 'time')}: only the first one is read`);
  if (dic && dic.count > 1) anomalies.push(`LC_DATA_IN_CODE present ${plural(dic.count, 'time')}: only the first one is read`);
  if (fs && !inLe(fs)) anomalies.push('function starts table outside __LINKEDIT');
  if (dic && !inLe(dic)) anomalies.push('data-in-code table outside __LINKEDIT');
  if (fs?.truncated) anomalies.push('truncated ULEB128: incomplete function starts table');
  const execSecs = m.sections.filter((s) => s.flags & 0x80000400 || s.seg === '__TEXT' && /^__text$|^__stubs$|^__stub_helper$/.test(s.name));
  const inCode = (a: number) => execSecs.some((s) => a >= s.addr && a < s.addr + s.size) || (!!text && a >= text.vmaddr && a < text.vmaddr + text.vmsize);
  const outOfText = m.functionStarts.filter((a) => !inCode(a)).length;
  if (outOfText) anomalies.push(`${plural(outOfText, 'function start')} outside the code`);
  for (let i = 1; i < m.functionStarts.length; i++) if (m.functionStarts[i] <= m.functionStarts[i - 1]) { anomalies.push('function starts not strictly increasing'); break; }
  // File offset → address: segment that contains the offset
  const toVa = (off: number) => { const s = m.segments.find((g) => off >= g.off && off < g.off + g.fsize); return s ? s.vmaddr + (off - s.off) : -1; };
  const owner = (va: number) => { let lo = 0, hi = m.functionStarts.length - 1, r = -1; while (lo <= hi) { const mid = (lo + hi) >> 1; if (m.functionStarts[mid] <= va) { r = mid; lo = mid + 1; } else hi = mid - 1; } return r >= 0 ? m.functionStarts[r] : undefined; };
  let leaving = 0;
  const dataInCode = m.dataInCode.map((d) => {
    const va = toVa(d.off), sec = m.sections.find((s) => va >= s.addr && va < s.addr + s.size), out = !sec || va + d.length > sec.addr + sec.size, own = va >= 0 ? owner(va) : undefined;
    if (out) leaving++;
    return { address: va >= 0 ? fmt(va) : `offset ${hex(d.off)} outside any segment`, offset: hex(d.off), length: d.length, kind: DIC_KIND[d.kind] ?? `kind ${d.kind}`, ...(own !== undefined ? { function: fmt(own) } : {}), ...(out ? { anomaly: 'leaves its section' } : {}) };
  });
  if (leaving) anomalies.push(`${plural(leaving, 'data-in-code range')} leaving their section`);
  return {
    starts: m.functionStarts.map((a, i) => ({ address: fmt(a), size: i + 1 < m.functionStarts.length ? m.functionStarts[i + 1] - a : '' })),
    dataInCode,
    summary: { function_starts: fs ? m.functionStarts.length : 'LC_FUNCTION_STARTS command missing', data_in_code: dic ? m.dataInCode.length : 'LC_DATA_IN_CODE command missing' },
    anomalies,
  };
}

/**
 * x64 unwind table (.pdata): each entry, whether it starts a function or extends another one (chained
 *  fragment), its parent and the primary entry of the chain; malformed, unsorted or overlapping entries.
 */
export function peUnwindChains(pe: Pe): { rows: { start: number; end: number; handler?: number; parent?: number; primary?: number; kind: string }[]; anomalies: string[] } {
  const by = new Map(pe.runtime.map((r) => [r.start, r])), anomalies: string[] = [];
  let unsorted = 0, overlap = 0, bad = 0, broken = 0;
  pe.runtime.forEach((r, i) => {
    if (r.end <= r.start) bad++;
    if (i && r.start < pe.runtime[i - 1].start) unsorted++;
    if (i && r.start < pe.runtime[i - 1].end && r.start >= pe.runtime[i - 1].start) overlap++;
  });
  const rows = pe.runtime.map((r) => {
    if (!r.chained) return { start: r.start, end: r.end, handler: r.handler, kind: 'function start' };
    // Primary: walk up the parents (at most 32 links, loop detected)
    let p = r.parent, primary = r.parent;
    for (let k = 0; p !== undefined && k < 32; k++) { const q = by.get(p); if (!q) { broken++; primary = undefined; break; } if (!q.chained) { primary = q.start; break; } p = q.parent; primary = p; }
    return { start: r.start, end: r.end, handler: r.handler, parent: r.parent, primary, kind: 'chained fragment' };
  });
  if (unsorted) anomalies.push(`${plural(unsorted, 'entry', 'entries')} out of increasing order (the loader assumes a sorted table)`);
  if (overlap) anomalies.push(`${plural(overlap, 'entry', 'entries')} overlapping the previous one`);
  if (bad) anomalies.push(`${plural(bad, 'malformed entry', 'malformed entries')} (end ≤ start)`);
  if (broken) anomalies.push(`${plural(broken, 'chained fragment')} whose parent is not in the table`);
  return { rows, anomalies };
}
