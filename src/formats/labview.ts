// LabVIEW containers (RSRC): VIs, controls, .llb libraries, and those that an executable built by LabVIEW stores
// in its RCDATA resources. Header, version recorded by the “vers” block, inventory of the blocks and of their
// sections (encoding, stored size, decoded size for zlib), block diagram heap (BDH*) and front panel heap (FPH*).
// Nothing is executed; no diagram is rebuilt.
import { inflateSync } from 'node:zlib';
import { hex } from '../util/bin.ts';
import { plural } from '../util/cut.ts';

const TYPES: Record<string, string> = { LVIN: 'VI (virtual instrument)', LVCC: 'custom control', LVAR: 'VI library (.llb)', LMNU: 'palette menu', LVSB: 'external subroutine (CIN)', iUWl: 'project library', sVIL: 'VI library', LVRS: 'LabVIEW resources' };
const SIG = [0x52, 0x53, 0x52, 0x43, 0x0d, 0x0a];
export const isLabview = (b: Uint8Array, at = 0) => b.length >= at + 32 && SIG.every((x, i) => b[at + i] === x) && b[at + 6] === 0 && b[at + 7] > 0 && b[at + 7] < 32 && /^[\x20-\x7e]{4}$/.test(Buffer.from(b.buffer, b.byteOffset + at + 8, 4).toString('latin1'));
export const labviewDesc = (b: Uint8Array) => { const t = Buffer.from(b.buffer, b.byteOffset + 8, 4).toString('latin1'); return `LabVIEW container (RSRC): ${TYPES[t] ?? t}`; };

export interface LvSection { block: string; index: number; name?: string; off: number; size: number; coding: 'none' | 'zlib' | 'xor' | 'unknown'; decoded?: number; why?: string }
const MAX_DEC = 64 << 20;
/** Reads an RSRC container at “at” in b (0 for a .vi/.ctl/.llb file). */
export function rsrc(b: Buffer, at = 0): { info: any; sections: LvSection[]; anomalies: string[] } {
  if (!isLabview(b, at)) throw new Error(`no RSRC container at ${hex(at)}`);
  const u = (o: number) => b.readUInt32BE(at + o), anomalies: string[] = [];
  const infoOff = u(16), infoSize = u(20), dataOff = u(24), dataSize = u(28), type = b.toString('latin1', at + 8, at + 12), creator = b.toString('latin1', at + 12, at + 16);
  if (at + infoOff + 52 > b.length) throw new Error(`RSRC container at ${hex(at)}: block table (${hex(at + infoOff)}) outside the file`);
  if (at + dataOff + dataSize > b.length) anomalies.push(`declared data area (${hex(dataOff)} + ${dataSize}) beyond the file`);
  // Copy of the header, then list: three words, offset and size of the block table
  // The names (Pascal strings) follow the block table: offset of the information area + size of the table
  const listOff = infoOff + 32, binfo = infoOff + u(listOff + 12), binfoSize = u(listOff + 16), names = infoOff + binfoSize;
  if (at + binfo + 4 > b.length) throw new Error('block table outside the file');
  const nBlocks = u(binfo) + 1;
  if (nBlocks > 4096) throw new Error(`RSRC container at ${hex(at)}: ${plural(nBlocks, 'block')} declared (at most 4,096)`);
  const sections: LvSection[] = [];
  let total = 0;
  for (let i = 0; i < nBlocks; i++) {
    const h = binfo + 4 + i * 12;
    if (at + h + 12 > b.length) { anomalies.push(`header of block ${i} outside the file`); break; }
    const ident = b.toString('latin1', at + h, at + h + 4), n = u(h + 4) + 1, so = binfo + u(h + 8);
    if ((total += n) > 100_000) throw new Error('RSRC container: more than 100,000 sections declared');
    for (let k = 0; k < n; k++) {
      const d = so + k * 20;
      if (at + d + 20 > b.length) { anomalies.push(`descriptor ${k} of block ${ident} outside the file`); break; }
      const idx = b.readInt32BE(at + d), nameOff = u(d + 4), dOff = u(d + 12), p = dataOff + dOff;
      let name: string | undefined;
      if (nameOff !== 0xffffffff) { const q = at + names + nameOff; if (q < b.length && q + 1 + b[q] <= b.length) name = b.toString('latin1', q + 1, q + 1 + b[q]); else anomalies.push(`name of section ${ident}/${idx} outside the file`); }
      if (at + p + 4 > b.length) { anomalies.push(`section ${ident}/${idx} outside the file`); continue; }
      const size = u(p), off = at + p + 4;
      if (off + size > b.length) { anomalies.push(`section ${ident}/${idx} (${size} bytes) beyond the file`); continue; }
      const s: LvSection = { block: ident, index: idx, ...(name ? { name } : {}), off, size, coding: 'none' };
      if (ident === 'LVzp') s.coding = 'xor';
      else if (size >= 6 && b[off + 4] === 0x78 && ((b[off + 4] << 8) | b[off + 5]) % 31 === 0) {
        const want = b.readUInt32BE(off);
        if (b[off + 5] & 0x20) { s.coding = 'unknown'; s.why = 'zlib stream with a preset dictionary'; }
        else if (want > MAX_DEC || size > MAX_DEC) { s.coding = 'unknown'; s.why = 'beyond 64 MiB, not decoded'; }
        else { try { const r = inflateSync(b.subarray(off + 4, off + size), { maxOutputLength: MAX_DEC }); if (r.length === want) { s.coding = 'zlib'; s.decoded = r.length; } else { s.coding = 'unknown'; s.why = `decoded to ${plural(r.length, 'byte')} instead of ${want}`; } } catch { s.coding = 'unknown'; s.why = 'unreadable zlib stream'; } }
      }
      sections.push(s);
    }
  }
  // Version: first word of the “vers” block — two digits for the major, one for the minor (BCD), then the patch
  const versBlock = sections.find((s) => s.block === 'vers');
  let version: string | null = null, coverage = 'missing', versionText: string | undefined;
  if (versBlock && versBlock.size >= 4) {
    const v = b.readUInt32BE(versBlock.off), dig = [(v >>> 28) & 15, (v >>> 24) & 15, (v >>> 20) & 15, (v >>> 16) & 15];
    if (dig.every((x) => x <= 9)) { version = `${dig[0] * 10 + dig[1]}.${dig[2]}${dig[3] ? `.${dig[3]}` : ''}`; coverage = 'observed'; } else coverage = 'unknown (non-decimal field)';
    // Version text: Pascal string after the version word and the language code (2 bytes)
    const q = versBlock.off + 6;
    if (q < versBlock.off + versBlock.size && q + 1 + b[q] <= versBlock.off + versBlock.size) { const s = b.toString('latin1', q + 1, q + 1 + b[q]); if (/^[\x20-\x7e]+$/.test(s)) versionText = s; }
  } else if (versBlock) coverage = 'unknown (block too short)';
  const ids = [...new Set(sections.map((s) => s.block))], lvzp = ids.includes('LVzp');
  // BDPW: MD5 hash of the block diagram password (that of the empty string when there is none)
  const pw = sections.find((s) => s.block === 'BDPW' && s.size >= 16), pwHash = pw ? b.toString('hex', pw.off, pw.off + 16) : undefined;
  const heap = (p: string) => (ids.some((x) => x.startsWith(p)) ? 'present' : type === 'LVIN' && !lvzp ? 'absent' : 'unknown');
  const info = {
    format: 'LabVIEW container (RSRC)', offset: hex(at), format_version: b.readUInt16BE(at + 6), type: `${type}${TYPES[type] ? ` (${TYPES[type]})` : ''}`, creator: creator,
    table: { offset: hex(infoOff), size: infoSize }, data: { offset: hex(dataOff), size: dataSize },
    labview_version: version, version_status: coverage, ...(versionText ? { version_text: versionText } : {}), diagram_heap: heap('BDH'), front_panel_heap: heap('FPH'),
    blocks: ids.map((id) => { const l = sections.filter((s) => s.block === id); return { block: id, sections: l.length, bytes: l.reduce((t, s) => t + s.size, 0), encoding: [...new Set(l.map((s) => s.coding))].join(', ') }; }),
    ...(pwHash ? { diagram_password: pwHash === 'd41d8cd98f00b204e9800998ecf8427e' ? 'none (BDPW holds the MD5 hash of the empty string)' : `present: protected diagram (MD5 hash ${pwHash})` } : {}),
    ...(lvzp ? { program_tree: 'LVzp block (embedded VIs, XOR-encoded): not decoded' } : {}),
  };
  return { info, sections, anomalies };
}
/** RSRC containers of a file: the file itself, or those stored in an executable (searched by signature). */
export function rsrcAll(b: Buffer): number[] {
  if (isLabview(b)) return [0];
  const out: number[] = [], sig = Buffer.from(SIG);
  for (let i = b.indexOf(sig); i >= 0 && out.length < 64; i = b.indexOf(sig, i + 6)) if (isLabview(b, i)) out.push(i);
  return out;
}
export function labview(b: Buffer): any {
  const found = rsrcAll(b);
  if (!found.length) throw new Error('no LabVIEW container (RSRC) in this file');
  // The largest container is described (that of a built executable), the others are counted
  const size = (at: number) => b.readUInt32BE(at + 24) + b.readUInt32BE(at + 28);
  const at = found.reduce((m, x) => (size(x) > size(m) ? x : m), found[0]), r = rsrc(b, at);
  return { ...r.info, ...(found.length > 1 ? { containers_found: found.length, others: found.filter((x) => x !== at).map((x) => hex(x)) } : {}), sections: r.sections.map((s) => ({ block: s.block, index: s.index, ...(s.name ? { name: s.name } : {}), offset: hex(s.off), size: s.size, encoding: s.coding, ...(s.decoded !== undefined ? { decoded_size: s.decoded } : {}), ...(s.why ? { reason: s.why } : {}) })), anomalies: r.anomalies };
}
