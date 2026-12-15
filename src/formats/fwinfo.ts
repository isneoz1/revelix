// Firmware: ARM M-profile and RISC-V (mtvec) vector tables, ESP-IDF NVS partition, Qualcomm MBN image
// (hash segment, verified hashes), Apple Image4 containers (IMG4, IM4P, IM4M, IM4R), uClinux bFLT
// executables. Read only, nothing is executed or decrypted; every anomaly is stated.
import { createHash } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { hex } from '../util/bin.ts';
import { parseAsn1, val, certInfo, type Asn1 } from './asn1.ts';
import { plural } from '../util/cut.ts';
import { blocks } from '../util/xml.ts';

const u32le = (b: Buffer, o: number) => (o + 4 <= b.length ? b.readUInt32LE(o) : undefined);

// ───── ARM M-profile ─────
export type ArmProfile = 'v6m' | 'v7m' | 'v8m-base' | 'v8m-main';
const SYS: [number, string, ArmProfile[]][] = [
  [1, 'Reset', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [2, 'NMI', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [3, 'HardFault', ['v6m', 'v7m', 'v8m-base', 'v8m-main']],
  [4, 'MemManage', ['v7m', 'v8m-main']], [5, 'BusFault', ['v7m', 'v8m-main']], [6, 'UsageFault', ['v7m', 'v8m-main']], [7, 'SecureFault', ['v8m-main']],
  [11, 'SVCall', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [12, 'DebugMonitor', ['v7m', 'v8m-main']], [14, 'PendSV', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [15, 'SysTick', ['v6m', 'v7m', 'v8m-base', 'v8m-main']],
];
/** Interrupt numbers → names, from a CMSIS-SVD file (<interrupt><name>…</name><value>n</value>). */
export function svdInterrupts(xml: string, maxNodes = 200_000): Map<number, string> & { skipped: number } {
  const out = new Map<number, string>();
  let n = 0;
  for (const body of blocks(xml, '<interrupt>', '</interrupt>')) {
    if (++n > maxNodes) continue; // counted, not read
    const name = /<name>([^<]+)<\/name>/.exec(body)?.[1]?.trim() || undefined, v = /<value>\s*(\d+)\s*<\/value>/.exec(body)?.[1];
    if (name && v !== undefined && !out.has(Number(v))) out.set(Number(v), name);
  }
  return Object.assign(out, { skipped: Math.max(0, n - maxNodes) });
}
/**
 * ARM M-profile vector table: initial stack, system exceptions according to the profile, external interrupts
 * up to the first implausible entry; handlers without the Thumb bit, outside the image, or shared (default stub).
 */
export function armVectors(b: Buffer, o: { base: number; offset?: number; profile?: ArmProfile | 'auto'; irqNames?: Map<number, string>; maxIrq?: number }): any {
  const off = o.offset ?? 0, base = o.base, end = base + b.length, anomalies: string[] = [];
  if (off + 64 > b.length) throw new Error('vector table: fewer than 16 readable entries');
  const sp = u32le(b, off)!, profile = o.profile && o.profile !== 'auto' ? o.profile : undefined;
  const inImage = (a: number) => a >= base && a < end;
  const handler = (a: number) => (a === 0 ? 'unused (0)' : `${hex((a & ~1) >>> 0)}${a & 1 ? '' : ' (Thumb bit missing)'}${inImage(a & ~1) ? '' : ' (outside the image)'}`);
  if (sp & 3) anomalies.push(`initial stack ${hex(sp)} not aligned on 4 bytes`);
  const rows: any[] = [], uses = new Map<number, string[]>();
  const note = (slot: string, a: number) => { if (!a) return; if (!(a & 1)) anomalies.push(`${slot}: Thumb bit missing (${hex(a)}), the processor would raise a fault`); if (!inImage(a & ~1)) anomalies.push(`${slot}: handler outside the image (${hex(a)})`); const k = (a & ~1) >>> 0; uses.set(k, [...(uses.get(k) ?? []), slot]); };
  for (const [i, name, prof] of SYS) {
    const a = u32le(b, off + 4 * i)!, applies = !profile || prof.includes(profile);
    if (!applies && a === 0) continue;
    rows.push({ entry: i, name: name + (!profile && prof.length < 4 ? ` (${prof.join(', ')})` : !applies ? ` (outside profile ${profile})` : ''), handler: handler(a) });
    note(name, a);
  }
  for (const i of [8, 9, 10, 13]) { const a = u32le(b, off + 4 * i)!; if (a) anomalies.push(`reserved entry ${i} non-zero (${hex(a)})`); }
  // External interrupts: as long as the entry is zero or a plausible Thumb handler inside the image
  const max = Math.min(o.maxIrq ?? 496, Math.floor((b.length - off) / 4) - 16);
  let irqs = 0, zeros = 0;
  for (let n = 0; n < max; n++) {
    const a = u32le(b, off + 64 + 4 * n)!;
    if (a !== 0 && (!(a & 1) || !inImage(a & ~1))) break;
    zeros = a === 0 ? zeros + 1 : 0;
    if (zeros > 32) break;
    irqs = n + 1;
  }
  irqs -= Math.min(zeros, irqs);
  const irqRows = Array.from({ length: irqs }, (_, n) => { const a = u32le(b, off + 64 + 4 * n)!; note(`IRQ${n}`, a); return { entry: 16 + n, irq: n, name: o.irqNames?.get(n) ?? null, handler: handler(a) }; });
  const shared = [...uses].filter(([, l]) => l.length > 1).map(([a, l]) => ({ handler: hex(a), entries: l.length, list: l.length > 12 ? `${l.slice(0, 12).join(', ')} … (${l.length})` : l.join(', ') })).sort((m, n) => n.entries - m.entries);
  return {
    architecture: `ARM M-profile${profile ? ` (${profile})` : ' (profile not specified: entries specific to v7-M/v8-M reported)'}`, base: hex(base), table_offset: hex(off), initial_stack: hex(sp), reset: handler(u32le(b, off + 4)!),
    exceptions: rows, interrupts: irqRows.length, interrupt_list: irqRows,
    ...(shared.length ? { shared_handlers: shared } : {}),
    ...(o.irqNames ? { svd_names: `${irqRows.filter((r) => r.name).length} of ${irqRows.length} interrupts named (SVD)` } : {}),
    anomalies,
  };
}

// ───── RISC-V: mtvec jump table (vectored mode) ─────
const sx = (v: number, bits: number) => (v << (32 - bits)) >> (32 - bits);
/** Jump of a slot: JAL x0, C.J, or AUIPC + JALR x0 (two slots); null if the instruction is not a jump. */
function rvJump(b: Buffer, o: number, pc: number): { target: number; how: string; size: number } | null {
  if (o + 2 > b.length) return null;
  const h = b.readUInt16LE(o);
  if ((h & 0xe003) === 0xa001) { // C.J
    const imm = (((h >> 12) & 1) << 11) | (((h >> 11) & 1) << 4) | (((h >> 9) & 3) << 8) | (((h >> 8) & 1) << 10) | (((h >> 7) & 1) << 6) | (((h >> 6) & 1) << 7) | (((h >> 3) & 7) << 1) | (((h >> 2) & 1) << 5);
    return { target: (pc + sx(imm, 12)) >>> 0, how: 'c.j', size: 2 };
  }
  if (o + 4 > b.length || (h & 3) !== 3) return null;
  const i = b.readUInt32LE(o), op = i & 0x7f, rd = (i >> 7) & 31;
  if (op === 0x6f && rd === 0) { const imm = (((i >>> 31) & 1) << 20) | (((i >> 12) & 0xff) << 12) | (((i >> 20) & 1) << 11) | (((i >> 21) & 0x3ff) << 1); return { target: (pc + sx(imm, 21)) >>> 0, how: 'jal', size: 4 }; }
  if (op === 0x17 && o + 8 <= b.length) {
    const j = b.readUInt32LE(o + 4);
    if ((j & 0x7f) === 0x67 && ((j >> 12) & 7) === 0 && ((j >> 7) & 31) === 0 && ((j >> 15) & 31) === rd) return { target: (pc + (i & 0xfffff000) + sx(j >>> 20, 12)) >>> 0, how: 'auipc + jalr', size: 8 };
  }
  return null;
}
const RV_IRQ: Record<number, string> = { 1: 'software (S)', 3: 'software (M)', 5: 'timer (S)', 7: 'timer (M)', 9: 'external (S)', 11: 'external (M)' };
export function riscvVectors(b: Buffer, o: { base: number; offset?: number; slots?: number }): any {
  const off = o.offset ?? 0, max = Math.min(o.slots ?? 64, Math.floor((b.length - off) / 4)), slots: any[] = [], anomalies: string[] = [];
  let skip = 0;
  for (let n = 0; n < max; n++) {
    if (skip) { skip--; continue; }
    const at = off + 4 * n, j = rvJump(b, at, o.base + at);
    if (!j) { if (n === 0) anomalies.push('the first slot is not a jump: direct mode (a single trap address) or wrong offset'); break; }
    if (j.size === 8) skip = 1;
    slots.push({ slot: n, address: hex(o.base + at), jump: j.how, to: hex(j.target), role: n === 0 ? 'exceptions (trap_entry)' : RV_IRQ[n] ? `interrupt ${RV_IRQ[n]}` : `interrupt ${n}`, ...(j.target < o.base || j.target >= o.base + b.length ? { anomaly: 'target outside the image' } : {}) });
  }
  const tgt = new Map<string, number>();
  for (const s of slots) tgt.set(s.to, (tgt.get(s.to) ?? 0) + 1);
  return {
    architecture: 'RISC-V (vectored mtvec)', base: hex(o.base), table_offset: hex(off), trap_entry_address: slots[0]?.to ?? null, reset_code_address: null,
    cases: slots.length, list: slots, shared_handlers: [...tgt].filter(([, n]) => n > 1).map(([a, n]) => ({ handler: a, cases: n })), anomalies,
  };
}

// ───── ESP-IDF NVS ─────
const nvsCrc = (d: Buffer) => crc32(d, 0xffffffff) >>> 0;
const NVS_TYPES: Record<number, string> = { 0x01: 'u8', 0x11: 'i8', 0x02: 'u16', 0x12: 'i16', 0x04: 'u32', 0x14: 'i32', 0x08: 'u64', 0x18: 'i64', 0x21: 'string', 0x41: 'blob (v1)', 0x42: 'blob data (v2)', 0x48: 'blob index (v2)' };
const PAGE_STATE: Record<number, string> = { 0xffffffff: 'empty', 0xfffffffe: 'active', 0xfffffffc: 'full', 0xfffffff8: 'freeing', 0xfffffff0: 'corrupt', 0: 'invalid' };
/**
 * NVS partition (v1 and v2): pages and their CRCs, namespaces, typed entries (integers, strings, v1 blobs, v2 blobs
 * reassembled from their chunks), recovery slot by slot after a damaged header, encrypted pages reported.
 */
export function espNvs(b: Buffer, o: { maxValue?: number } = {}): any {
  if (b.length < 4096) throw new Error('NVS: less than one page (4,096 bytes)');
  const maxValue = o.maxValue ?? 256, pages: any[] = [], items: any[] = [], anomalies: string[] = [], ns = new Map<number, string>([[0, '(namespaces)']]);
  type Blob = { chunks: Map<number, Buffer>; index?: { size: number; count: number; start: number } };
  const blobParts = new Map<string, Blob>(), blob = (k: string): Blob => { let r = blobParts.get(k); if (!r) blobParts.set(k, (r = { chunks: new Map() })); return r; };
  const show = (d: Buffer, text: boolean) => (text ? JSON.stringify(d.toString('utf8').replace(/(?<!\0)\0+$/, '')).slice(0, maxValue) : d.length > maxValue / 2 ? `${d.subarray(0, maxValue / 2).toString('hex')}… (${plural(d.length, 'byte')})` : d.toString('hex'));
  for (let p = 0; p + 4096 <= b.length; p += 4096) {
    const pg = b.subarray(p, p + 4096), state = pg.readUInt32LE(0), seq = pg.readUInt32LE(4), ver = pg[8], crcOk = nvsCrc(pg.subarray(4, 28)) === pg.readUInt32LE(28);
    if (state === 0xffffffff && pg.every((x) => x === 0xff)) { pages.push({ page: p / 4096, state: 'empty' }); continue; }
    const known = state in PAGE_STATE;
    if (!known) {
      // Neither a known state nor a CRC: encrypted page (XTS-AES, random-looking bytes) or damaged
      const distinct = new Set(pg.subarray(0, 256)).size;
      pages.push({ page: p / 4096, state: distinct > 200 ? 'encrypted (XTS-AES) or unreadable' : 'unknown state', header_crc: crcOk ? 'correct' : 'wrong' });
      anomalies.push(`page ${p / 4096}: ${distinct > 200 ? 'random-looking content (encrypted NVS?), not decoded' : `unknown state ${hex(state)}, not decoded`}`);
      continue;
    }
    pages.push({ page: p / 4096, state: PAGE_STATE[state], sequence: seq, version: ver === 0xff ? 1 : ver === 0xfe ? 2 : `0x${ver.toString(16)}`, header_crc: crcOk ? 'correct' : 'WRONG' });
    if (!crcOk) anomalies.push(`page ${p / 4096}: wrong header CRC`);
    let skip = 0;
    for (let i = 0; i < 126; i++) {
      if (skip) { skip--; continue; }
      const st = (pg[32 + (i >> 2)] >> ((i & 3) * 2)) & 3;
      if (st !== 2) continue; // 3 empty, 0 erased
      const e = pg.subarray(64 + i * 32, 96 + i * 32), nsIdx = e[0], type = e[1], span = e[2], chunk = e[3], key = e.toString('utf8', 8, 24).replace(/\0[\s\S]*$/, '');
      const okCrc = nvsCrc(Buffer.concat([e.subarray(0, 4), e.subarray(8, 32)])) === e.readUInt32LE(4);
      if (!okCrc || !(type in NVS_TYPES) || span < 1 || i + span > 126) { anomalies.push(`page ${p / 4096}, slot ${i}: entry header ${okCrc ? 'inconsistent' : 'with a wrong CRC'}, slot skipped (resuming at the next one)`); continue; }
      skip = span - 1;
      const nsName = ns.get(nsIdx) ?? `#${nsIdx}`;
      const base = { page: p / 4096, slot: i, namespace: nsName, key: key, type: NVS_TYPES[type] };
      if (type <= 0x18 && (type & 0x0f) <= 8 && type !== 0x21) {
        const w = type & 0x0f, signed = !!(type & 0x10), v = w === 8 ? (signed ? e.readBigInt64LE(24) : e.readBigUInt64LE(24)).toString() : String(signed ? e.readIntLE(24, w) : e.readUIntLE(24, w));
        if (nsIdx === 0) ns.set(Number(v), key);
        items.push({ ...base, value: v });
        continue;
      }
      if (type === 0x48) { blob(`${nsIdx}/${key}`).index = { size: e.readUInt32LE(24), count: e[28], start: e[29] }; items.push({ ...base, value: `blob of ${plural(e.readUInt32LE(24), 'byte')} in ${plural(e[28], 'chunk')}` }); continue; }
      // String, v1 blob, v2 blob chunk: size, data CRC, data in the following slots
      const size = e.readUInt16LE(24), dcrc = e.readUInt32LE(28), data = pg.subarray(96 + i * 32, 96 + i * 32 + size), dataOk = size <= (span - 1) * 32 && nvsCrc(data) === dcrc;
      if (!dataOk) anomalies.push(`page ${p / 4096}, slot ${i} (${key}): wrong data CRC`);
      if (type === 0x42) { blob(`${nsIdx}/${key}`).chunks.set(chunk, Buffer.from(data)); continue; }
      items.push({ ...base, size: size, value: show(data, type === 0x21), ...(dataOk ? {} : { anomaly: 'wrong data CRC' }) });
    }
  }
  // v2 blobs: chunks joined in the order of the index
  for (const [k, r] of blobParts) {
    if (!r.index) { anomalies.push(`${k}: blob chunks without an index`); continue; }
    const parts: Buffer[] = [];
    let missing = 0;
    for (let c = r.index.start; c < r.index.start + r.index.count; c++) { const d = r.chunks.get(c); if (d) parts.push(d); else missing++; }
    const all = Buffer.concat(parts), [nsIdx, key] = [Number(k.split('/')[0]), k.slice(k.indexOf('/') + 1)];
    items.push({ namespace: ns.get(nsIdx) ?? `#${nsIdx}`, key: key, type: 'blob (v2, reassembled)', size: all.length, value: show(all, false), ...(missing || all.length !== r.index.size ? { anomaly: `${plural(missing, 'chunk')} missing, ${plural(all.length, 'byte')} out of ${r.index.size}` } : {}) });
  }
  return { pages: pages.length, page_details: pages, namespaces: [...ns].filter(([i]) => i).map(([i, n]) => ({ index: i, name: n })), entries: items.filter((q) => q.namespace !== '(namespaces)').length, list: items.filter((q) => q.namespace !== '(namespaces)'), anomalies };
}

// ───── Qualcomm MBN ─────
const PT_NULL = 0, SEG_HASH = 2, SEG_HDR = 7;
/**
 * Signed Qualcomm image (ELF with a hash segment, MBN header v3, v5, v6 or v7): header, hash of each
 * segment recomputed and compared, signatures and certificate chains (OU: SW_ID, HW_ID…). Raw v3 format too.
 */
export function qcomMbn(b: Buffer): any {
  if (b.readUInt32BE(0) !== 0x7f454c46) return mbnRaw(b);
  const is64 = b[4] === 2, le = b[5] === 1;
  if (!le) throw new Error('MBN: big-endian ELF not supported');
  const phoff = is64 ? Number(b.readBigUInt64LE(0x20)) : b.readUInt32LE(0x1c), phsz = b.readUInt16LE(is64 ? 0x36 : 0x2a), phn = b.readUInt16LE(is64 ? 0x38 : 0x2c);
  const ph = Array.from({ length: phn }, (_, i) => { const q = phoff + i * phsz; return is64 ? { type: b.readUInt32LE(q), flags: b.readUInt32LE(q + 4), off: Number(b.readBigUInt64LE(q + 8)), vaddr: Number(b.readBigUInt64LE(q + 16)), filesz: Number(b.readBigUInt64LE(q + 32)) } : { type: b.readUInt32LE(q), off: b.readUInt32LE(q + 4), vaddr: b.readUInt32LE(q + 8), filesz: b.readUInt32LE(q + 16), flags: b.readUInt32LE(q + 24) }; });
  const segType = (f: number) => (f >>> 24) & 7, hs = ph.findIndex((p) => p.type === PT_NULL && segType(p.flags) === SEG_HASH);
  if (hs < 0) return { format: 'ELF without a Qualcomm hash segment', segments: ph.length, note: 'unsigned image in MBN format (or another chip family)' };
  const h = ph[hs], o = h.off, ver = b.readUInt32LE(o + 4), w = (k: number) => b.readUInt32LE(o + 4 * k);
  let hdrSize: number, hashSize: number, algo: 'sha256' | 'sha384', parts: { name: string; size: number }[], extra: any = {};
  if (ver === 3) { hdrSize = 40; hashSize = w(5); algo = 'sha256'; parts = [{ name: 'hashes', size: hashSize }, { name: 'signature', size: w(7) }, { name: 'certificate chain', size: w(9) }]; extra = { flash_address: hex(w(2)), destination_address: hex(w(3)) }; }
  else if (ver === 5 || ver === 6) {
    hdrSize = ver === 5 ? 40 : 48; hashSize = w(5); algo = ver === 5 ? 'sha256' : 'sha384';
    parts = [...(ver === 6 ? [{ name: 'Qualcomm metadata', size: w(10) }, { name: 'OEM metadata', size: w(11) }] : []), { name: 'hashes', size: hashSize }, { name: 'Qualcomm signature', size: w(2) }, { name: 'Qualcomm chain', size: w(3) }, { name: 'OEM signature', size: w(7) }, { name: 'OEM chain', size: w(9) }];
  } else if (ver === 7) {
    hdrSize = 64; hashSize = w(5); algo = w(14) === 2 ? 'sha256' : 'sha384';
    parts = [{ name: 'Qualcomm metadata', size: w(3) }, { name: 'OEM metadata', size: w(4) }, { name: 'hashes', size: hashSize }, { name: 'Qualcomm signature', size: w(6) }, { name: 'Qualcomm chain', size: w(7) }, { name: 'OEM signature', size: w(8) }, { name: 'OEM chain', size: w(9) }];
    extra = { common_metadata: { version: `${w(10)}.${w(11)}`, software_id: hex(w(12)), secondary_software_id: hex(w(13)), algorithm: w(14) === 2 ? 'SHA-256' : w(14) === 3 ? 'SHA-384' : `#${w(14)}`, measurement_register: w(15) } };
  } else return { format: 'MBN', version: ver, note: `unknown header version ${ver}: structure not decoded` };
  // Hashes: one per program header (0: ELF headers; hash segment: zeros)
  const dlen = algo === 'sha256' ? 32 : 48, at = new Map<string, number>();
  let q = o + hdrSize;
  for (const p of parts) { at.set(p.name, q); q += p.size; }
  const hashesAt = at.get('hashes')!, n = Math.floor(hashSize / dlen), checks: any[] = [];
  let ok = 0, bad = 0;
  for (let i = 0; i < Math.min(n, ph.length); i++) {
    const want = b.subarray(hashesAt + i * dlen, hashesAt + (i + 1) * dlen), p = ph[i];
    if (i === hs) { checks.push({ segment: i, kind: 'hash segment', hash: 'not covered (itself)' }); continue; }
    if (!p.filesz || want.every((x) => x === 0)) { checks.push({ segment: i, kind: segType(p.flags) === SEG_HDR ? 'ELF headers' : 'no data', hash: want.every((x) => x === 0) ? 'empty' : 'declared without data' }); continue; }
    if (p.off + p.filesz > b.length) { bad++; checks.push({ segment: i, hash: 'segment truncated in the file' }); continue; }
    const got = createHash(algo).update(b.subarray(p.off, p.off + p.filesz)).digest();
    if (got.equals(want)) ok++; else bad++;
    checks.push({ segment: i, kind: segType(p.flags) === SEG_HDR ? 'ELF headers' : `loaded at ${hex(p.vaddr)}`, size: p.filesz, hash: got.equals(want) ? 'correct' : 'WRONG (content modified)' });
  }
  const chain = (name: string) => { const s = at.get(name), size = parts.find((x) => x.name === name)?.size ?? 0; return s !== undefined && size ? certs(b.subarray(s, s + size)) : []; };
  const ou = (l: any[]) => l.flatMap((c) => String(c.subject).match(/OU=\d\d [0-9A-F]+ [A-Z_]+/g) ?? []);
  const qc = chain('Qualcomm chain'), oem = chain('OEM chain').length ? chain('OEM chain') : chain('certificate chain');
  return {
    format: `Qualcomm MBN v${ver} (ELF ${is64 ? '64' : '32'} bits)`, hash_segment: { index: hs, offset: hex(o), size: h.filesz, algorithm: algo.toUpperCase() }, ...extra,
    sections: parts.map((p) => ({ part: p.name, size: p.size })), hashes: { correct: ok, wrong: bad, detail: checks },
    ...(qc.length ? { qualcomm_chain: qc } : {}), ...(oem.length ? { oem_chain: oem } : {}), ...(ou([...qc, ...oem]).length ? { ou_fields: ou([...qc, ...oem]) } : {}),
    note: 'signatures not verified (manufacturer root keys missing); only the segment hashes are',
    ...(bad ? { alert: `${plural(bad, 'segment')} no longer match their signed hash` } : {}),
  };
}
/** Raw MBN v3 header (old SBL/APPSBL loaders), 40 bytes at the start of the file. */
function mbnRaw(b: Buffer): any {
  const w = (k: number) => b.readUInt32LE(4 * k);
  if (b.length < 40 || w(1) !== 3 || w(4) !== w(5) + w(7) + w(9)) throw new Error('neither a Qualcomm-signed ELF nor a raw MBN v3 header');
  return { format: 'raw Qualcomm MBN v3', image_id: w(0), source: hex(w(2)), destination: hex(w(3)), image_size: w(4), code_size: w(5), signature: { address: hex(w(6)), size: w(7) }, chain: { address: hex(w(8)), size: w(9) } };
}
/** DER certificates placed end to end (0xff padding tolerated). */
function certs(d: Buffer): any[] {
  const out: any[] = [];
  for (let p = 0; p + 4 < d.length && out.length < 8;) {
    if (d[p] !== 0x30) break;
    try { const n = parseAsn1(d, p), raw = d.subarray(p, p + n.hdr + n.len), c = certInfo(raw); out.push({ subject: c.subject, issuer: c.issuer, not_before: c.notBefore.slice(0, 10), not_after: c.notAfter.slice(0, 10), key: `${c.keyType} ${c.keyBits ?? ''}`.trim() }); p += n.hdr + n.len; } catch { break; }
  }
  return out;
}

// ───── Apple Image4 ─────
const fourcc = (t: number) => String.fromCharCode((t >>> 24) & 255, (t >>> 16) & 255, (t >>> 8) & 255, t & 255).replace(/\0/g, '');
const ia5 = (n?: Asn1) => (n ? val(n).toString('latin1') : '');
/** Value of an IM4M property: integer, boolean, string or bytes (abbreviated). */
function prop(n: Asn1): any {
  const v = val(n);
  if (n.tag === 2) return v.length <= 6 ? v.readUIntBE(0, v.length || 1) : `0x${v.toString('hex')}`;
  if (n.tag === 1) return v[0] !== 0;
  if (n.tag === 22 || n.tag === 12) return v.toString('utf8');
  return v.length > 48 ? `${v.subarray(0, 48).toString('hex')}… (${plural(v.length, 'byte')})` : v.toString('hex');
}
/** Properties of an IM4M set (MANB → MANP and one entry per image: DGST, EKEY…). */
function im4mProps(set: Asn1): Record<string, any> {
  const out: Record<string, any> = {};
  for (const k of set.kids) {
    const seq = k.kids[0];
    if (!seq || seq.kids.length < 2) continue;
    const name = ia5(seq.kids[0]), v = seq.kids[1];
    out[name] = v.tag === 17 ? im4mProps(v) : prop(v);
  }
  return out;
}
/** Image4 container: IMG4 (IM4P + IM4M + IM4R), or a lone IM4P / IM4M. */
export function img4(b: Buffer): any {
  const root = parseAsn1(b), kind = ia5(root.kids[0]);
  const im4p = (s: Asn1) => { const [, type, desc, data, ...rest] = s.kids, payload = data ? val(data) : Buffer.alloc(0), comp = rest.find((k) => k.tag === 16 && k.kids.length === 2 && k.kids[0].tag === 2), kbag = rest.find((k) => k.tag === 4);
    return { type: ia5(type), description: ia5(desc), size: payload.length, compression: payload.toString('latin1', 0, 8) === 'complzss' ? 'LZSS (complzss)' : /^bvx[2n-]/.test(payload.toString('latin1', 0, 4)) ? 'LZFSE' : comp ? `algorithm ${prop(comp.kids[0])}, ${prop(comp.kids[1])} decompressed bytes` : 'none declared', encrypted: kbag ? 'yes (KBAG key bag: encrypted payload)' : 'no', payload_sha384: createHash('sha384').update(payload).digest('hex') }; };
  const im4m = (s: Asn1) => {
    const [, version, set, sig, chain] = s.kids, props = set ? im4mProps(set) : {}, manb = props.MANB ?? {}, manp = manb.MANP ?? {};
    const images = Object.entries(manb).filter(([k]) => k !== 'MANP').map(([k, v]: [string, any]) => ({ image: k, hash: v?.DGST ?? null, ...(v?.EKEY !== undefined ? { encrypted_key: v.EKEY } : {}), ...(v?.EPRO !== undefined ? { production: v.EPRO } : {}) }));
    const cs: any[] = [];
    if (chain) for (const c of chain.kids) { try { const raw = b.subarray(c.off, c.off + c.hdr + c.len), x = certInfo(raw); cs.push({ subject: x.subject, issuer: x.issuer, not_before: x.notBefore.slice(0, 10), not_after: x.notAfter.slice(0, 10) }); } catch { /* unreadable certificate */ } }
    return { version: version ? prop(version) : null, device: { CHIP: manp.CHIP ?? null, BORD: manp.BORD ?? null, ECID: manp.ECID ?? null, CPRO: manp.CPRO ?? null, CSEC: manp.CSEC ?? null, SDOM: manp.SDOM ?? null, BNCH: manp.BNCH ?? null, snon: manp.snon ?? null }, manp_properties: manp, images, signature: sig ? `${plural(val(sig).length, 'byte')}` : null, certificates: cs, note: 'signature not verified (Apple\'s key: offline); properties as declared' };
  };
  if (kind === 'IM4P') return { format: 'IM4P (Image4 payload)', payload: im4p(root) };
  if (kind === 'IM4M') return { format: 'IM4M (Image4 manifest, ticket)', manifest: im4m(root) };
  if (kind !== 'IMG4') throw new Error('Image4: IMG4, IM4P or IM4M header expected');
  const p = root.kids.find((k) => k.tag === 16 && ia5(k.kids[0]) === 'IM4P'), m = root.kids.find((k) => k.cls === 2 && k.tag === 0)?.kids[0], r = root.kids.find((k) => k.cls === 2 && k.tag === 1)?.kids[0];
  const restore = r ? Object.fromEntries((r.kids[1]?.kids ?? []).map((k) => { const s = k.kids[0]; return [ia5(s?.kids[0]), s?.kids[1] ? prop(s.kids[1]) : null]; })) : undefined;
  return { format: 'IMG4 (Image4 container)', payload: p ? im4p(p) : null, manifest: m ? im4m(m) : null, ...(restore ? { restore: restore } : {}) };
}

// ───── uClinux bFLT ─────
const BFLT_FLAGS: [number, string][] = [[0x1, 'RAM (loaded into RAM)'], [0x2, 'GOTPIC (GOT table)'], [0x4, 'GZIP (compressed code and data)'], [0x8, 'GZDATA (compressed data)'], [0x10, 'KTRACE'], [0x20, 'L1STK']];
/** uClinux bFLT executable (64-byte header, big-endian): segments, entry point, stack, relocations. */
export function bflt(b: Buffer): any {
  if (b.toString('latin1', 0, 4) !== 'bFLT') throw new Error('bFLT: signature missing');
  const w = (k: number) => b.readUInt32BE(4 * k), rev = w(1), flags = w(9), entry = w(2), dataStart = w(3), dataEnd = w(4), bssEnd = w(5), relocStart = w(7), relocCount = w(8);
  const anomalies: string[] = [];
  if (!(dataStart <= dataEnd && dataEnd <= bssEnd)) anomalies.push('segments declared out of order');
  const gz = !!(flags & 0x4);
  if (!gz && relocStart + relocCount * 4 > b.length) anomalies.push('relocation table beyond the file');
  const relocs = gz ? [] : Array.from({ length: Math.min(relocCount, 16) }, (_, i) => hex(b.readUInt32BE(relocStart + 4 * i)));
  return {
    format: `uClinux bFLT v${rev}`, entry_point: hex(entry), code: { start: hex(0x40), end: hex(dataStart), size: dataStart - 0x40 }, data: { start: hex(dataStart), end: hex(dataEnd), size: dataEnd - dataStart }, bss: bssEnd - dataEnd, stack: w(6),
    relocations: { offset: hex(relocStart), count: relocCount, first: relocs }, options: BFLT_FLAGS.filter(([m]) => flags & m).map((x) => x[1]), ...(w(10) ? { built_on: new Date(w(10) * 1000).toISOString() } : {}),
    next_step: gz ? 'compressed code (gzip): unpack decompresses it before any analysis' : 'open lang=<processor> base=0 to analyze the code (64-byte header before the code)', anomalies,
  };
}

// ───── ESP32 / ESP8266 application or bootloader image (esp_image_header_t) ─────
const ESP_CHIP: Record<number, string> = { 0: 'ESP32', 2: 'ESP32-S2', 5: 'ESP32-C3', 9: 'ESP32-S3', 12: 'ESP32-C2', 13: 'ESP32-C6', 16: 'ESP32-H2', 18: 'ESP32-P4', 20: 'ESP32-C61', 23: 'ESP32-C5' };
const ESP_MODE = ['QIO', 'QOUT', 'DIO', 'DOUT', 'FAST_READ', 'SLOW_READ'], ESP_SIZE = ['1 MB', '2 MB', '4 MB', '8 MB', '16 MB', '32 MB', '64 MB', '128 MB'], ESP_FREQ: Record<number, string> = { 0: '40 MHz', 1: '26 MHz', 2: '20 MHz', 0xf: '80 MHz' };
export const isEspImage = (b: Uint8Array) => b.length >= 32 && b[0] === 0xe9 && b[1] >= 1 && b[1] <= 16 && b[2] <= 5;
/**
 * Header, chip, segments (address, size), checksum (0xEF xor the data) and appended SHA-256 verified,
 * application descriptor (version, project, date, ESP-IDF version). ESP8266: short header (8 bytes).
 */
export function espImage(b: Buffer): any {
  if (!isEspImage(b)) throw new Error('ESP image: 0xE9 signature missing');
  const anomalies: string[] = [], n = b[1];
  // ESP32 and later: 24-byte extended header (known chip identifier, zero reserved bytes)
  const ext = b.length >= 24 && ESP_CHIP[b.readUInt16LE(12)] !== undefined && b.subarray(19, 23).every((x) => x === 0) && b[23] <= 1;
  const head = ext ? 24 : 8, segs: any[] = [];
  let p = head, sum = 0xef, desc: any;
  for (let i = 0; i < n; i++) {
    if (p + 8 > b.length) { anomalies.push(`segment ${i}: header beyond the file`); break; }
    const addr = b.readUInt32LE(p), len = b.readUInt32LE(p + 4);
    if (p + 8 + len > b.length) { anomalies.push(`segment ${i} (${hex(addr)}, ${plural(len, 'byte')}) beyond the file: not read`); break; }
    const d = b.subarray(p + 8, p + 8 + len);
    for (const x of d) sum ^= x;
    const region = addr >= 0x3f000000 && addr < 0x3f800000 || addr >= 0x3c000000 && addr < 0x3e000000 ? 'data in flash (DROM)' : addr >= 0x3f800000 && addr < 0x40000000 || addr >= 0x3fc00000 && addr < 0x3ff00000 ? 'data RAM (DRAM)' : addr >= 0x400c2000 && addr < 0x40c00000 || addr >= 0x42000000 && addr < 0x44000000 ? 'code in flash (IROM)' : addr >= 0x40000000 && addr < 0x400c2000 || addr >= 0x40800000 && addr < 0x40900000 ? 'code RAM (IRAM)' : addr >= 0x50000000 && addr < 0x50010000 ? 'RTC memory' : 'other';
    segs.push({ n: i, address: hex(addr), size: len, offset: hex(p + 8), zone: region });
    // Application descriptor (esp_app_desc_t) at the start of the first data segment
    if (!desc && len >= 256 && d.readUInt32LE(0) === 0xabcd5432) {
      const str = (o: number, l: number) => d.toString('latin1', o, o + l).replace(/\0[\s\S]*$/, '');
      desc = { version: str(16, 32), project: str(48, 32), compiled_on: `${str(96, 16)} ${str(80, 16)}`, esp_idf: str(112, 32), sha256_elf: d.toString('hex', 144, 176), security_version: d.readUInt32LE(4) };
    }
    p += 8 + len;
  }
  let checksum: any = null, sha: any = null;
  if (segs.length === n) {
    const ck = p + (15 - (p % 16));
    if (ck < b.length) { checksum = { declared: hex(b[ck], 2), computed: hex(sum, 2), consistency: b[ck] === sum }; if (b[ck] !== sum) anomalies.push(`declared checksum ${hex(b[ck], 2)}, computed ${hex(sum, 2)}`); }
    if (ext && b[23] === 1) {
      const end = ck + 1;
      if (end + 32 <= b.length) { const calc = createHash('sha256').update(b.subarray(0, end)).digest('hex'), dec = b.toString('hex', end, end + 32); sha = { consistency: calc === dec, declared: dec, ...(calc !== dec ? { computed: calc } : {}) }; if (calc !== dec) anomalies.push('appended SHA-256 disagrees with the image'); }
      else anomalies.push('SHA-256 announced but missing (truncated file)');
    }
  }
  const f3 = b[3];
  // Complete flash image: bootloader, partition table at 0x8000 (0xAA50 entries), applications at the declared offsets
  // (the bootloader is in flash at 0x1000 on ESP32 and ESP32-S2, at 0 elsewhere: the table is therefore at 0x7000 or 0x8000 of the file)
  let partitions: any[] | undefined, apps: any[] | undefined, flashBase = 0;
  const table = [0x8000, 0x7000].find((t) => b.length >= t + 32 && b[t] === 0xaa && b[t + 1] === 0x50);
  if (table !== undefined) {
    flashBase = 0x8000 - table;
    const TYPES: Record<number, string> = { 0: 'application', 1: 'data' }, DATA: Record<number, string> = { 0: 'ota', 1: 'phy', 2: 'nvs', 3: 'coredump', 4: 'nvs_keys', 5: 'efuse', 0x80: 'esphttpd', 0x81: 'fat', 0x82: 'spiffs', 0x83: 'littlefs' };
    partitions = []; apps = [];
    for (let q = table; q + 32 <= Math.min(b.length, table + 0x1000) && b[q] === 0xaa && b[q + 1] === 0x50; q += 32) {
      const ty = b[q + 2], st = b[q + 3], off = b.readUInt32LE(q + 4), size = b.readUInt32LE(q + 8), label = b.toString('latin1', q + 12, q + 28).replace(/\0[\s\S]*$/, ''), fo = off - flashBase;
      partitions.push({ name: label, type: TYPES[ty] ?? hex(ty, 2), subtype: ty === 0 ? (st === 0 ? 'factory' : st >= 0x10 && st < 0x20 ? `ota_${st - 0x10}` : st === 0x20 ? 'test' : hex(st, 2)) : DATA[st] ?? hex(st, 2), flash_address: hex(off), size: size, ...(fo + size > b.length ? { outside_file: fo >= b.length ? 'fully' : 'partly' } : {}) });
      if (ty === 0 && fo >= 0 && fo < b.length && isEspImage(b.subarray(fo))) { try { const a = espImage(b.subarray(fo, Math.min(b.length, fo + size))); apps.push({ partition: label, ...a, list: undefined, segment_details: a.list }); } catch (e: any) { anomalies.push(`application “${label}” unreadable: ${e.message}`); } }
    }
  }
  return {
    format: ext ? `ESP image (${ESP_CHIP[b.readUInt16LE(12)]})${partitions ? ': complete flash (bootloader, partitions, applications)' : ''}` : 'ESP8266 image (short header)',
    ...(partitions ? { flash_boot: hex(flashBase), partitions, applications: apps } : {}), entry_point: hex(b.readUInt32LE(4)), segments: n,
    flash: { mode: ESP_MODE[b[2]] ?? b[2], frequency: ESP_FREQ[f3 & 0xf] ?? hex(f3 & 0xf), size: ESP_SIZE[f3 >> 4] ?? hex(f3 >> 4) },
    ...(ext ? { revision_min: (b.readUInt16LE(15) / 100).toFixed(2), revision_max: (b.readUInt16LE(17) / 100).toFixed(2), added_sha256: b[23] === 1 } : {}),
    list: segs, checksum: checksum, ...(sha ? { sha256: sha } : {}), ...(desc ? { application: desc } : {}),
    next_step: ext ? `open (code ${ESP_CHIP[b.readUInt16LE(12)]}: ${/C[2356]|H2|P4|C61/.test(ESP_CHIP[b.readUInt16LE(12)]) ? 'RISC-V' : 'Xtensa'})` : 'open (Xtensa LX106 code)', anomalies,
  };
}
