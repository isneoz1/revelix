// Virtual disks (QCOW2, VDI, VMDK, VHD, VHDX, EnCase) and partition tables (GPT, MBR, APM).
import zlib from 'node:zlib';
import { CodecError } from './codecs.ts';
import type { Archive, Entry } from './archive.ts';
import { plural } from '../util/cut.ts';

/** Medium read on demand: the virtual size can exceed the memory. */
export interface Disk { size: number; read(off: number, n: number): Buffer; kind: string; notes: string[] }
const LIM = 2 ** 31 - 4096;
const n64 = (b: Buffer, o: number, le = true) => Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o));
export const rawDisk = (b: Buffer): Disk => ({ size: b.length, kind: 'raw', notes: [], read: (o, n) => { const r = Buffer.alloc(n); if (o < b.length) b.copy(r, 0, o, Math.min(b.length, o + n)); return r; } });
/** Medium made of fixed-size blocks; “block” returns null for an empty block. */
function blocky(kind: string, size: number, bs: number, block: (i: number) => Buffer | null, notes: string[] = []): Disk {
  const cache = new Map<number, Buffer | null>();
  const get = (i: number) => { let x = cache.get(i); if (x === undefined) { x = block(i); if (cache.size > 64) cache.clear(); cache.set(i, x); } return x; };
  return { kind, size, notes, read: (off, n) => { const out = Buffer.alloc(n); for (let p = 0; p < n && off + p < size;) { const i = Math.floor((off + p) / bs), o = (off + p) - i * bs, k = Math.min(bs - o, n - p), x = get(i); if (x) x.copy(out, p, o, Math.min(x.length, o + k)); p += k; } return out; } };
}
export function qcow2(b: Buffer): Disk {
  const ver = b.readUInt32BE(4), cb = b.readUInt32BE(20), size = n64(b, 24, false), l1n = b.readUInt32BE(36), l1 = n64(b, 40, false), cs = 2 ** cb, notes: string[] = [`version ${ver}`], zst = ver >= 3 && b.readUInt32BE(100) > 104 && b[104] === 1;
  if (cb < 9 || cb > 21) throw new CodecError('QCOW2: cluster size');
  if (b.readUInt32BE(32)) throw new CodecError('QCOW2: encrypted image');
  if (b.readUInt32BE(16)) notes.push(`base image: ${b.toString('utf8', n64(b, 8, false), n64(b, 8, false) + b.readUInt32BE(16))}`);
  const per = cs / 8, MASK = 0x00fffffffffffe00n;
  return blocky('QCOW2', size, cs, (i) => {
    const a = Math.floor(i / per);
    if (a >= l1n) return null;
    const l2 = Number(b.readBigUInt64BE(l1 + a * 8) & MASK);
    if (!l2) return null;
    const e = b.readBigUInt64BE(l2 + (i % per) * 8);
    if ((e >> 62n) & 1n) { const x = 62n - BigInt(cb - 8), off = Number(e & ((1n << x) - 1n)), sect = Number((e >> x) & ((1n << BigInt(cb - 8)) - 1n)), len = (sect + 1) * 512 - (off & 511), raw = b.subarray(off, off + len); return zst ? (zlib as any).zstdDecompressSync(raw) : zlib.inflateRawSync(raw, { finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: cs }); }
    const off = Number(e & MASK);
    return !off || (ver >= 3 && e & 1n) ? null : b.subarray(off, off + cs);
  }, notes);
}
export function vdi(b: Buffer): Disk {
  if (b.readUInt32LE(64) !== 0xbeda107f) throw new CodecError('VDI: signature');
  const map = b.readUInt32LE(340), data = b.readUInt32LE(344), size = n64(b, 368), bs = b.readUInt32LE(376), n = b.readUInt32LE(384);
  return blocky('VDI', size, bs, (i) => { if (i >= n) return null; const v = b.readUInt32LE(map + i * 4); return v >= 0xfffffffe ? null : b.subarray(data + v * bs, data + (v + 1) * bs); }, [b.readUInt32LE(76) === 2 ? 'fixed size' : 'dynamic']);
}
export function vmdk(b: Buffer): Disk {
  if (b.toString('latin1', 0, 4) !== 'KDMV') { const t = b.toString('latin1', 0, Math.min(b.length, 4096)); if (/# Disk DescriptorFile/.test(t)) throw new CodecError(`VMDK: descriptor only; open the data file (${[...t.matchAll(/"([^"]+\.vmdk)"/g)].map((m) => m[1]).slice(0, 4).join(', ')})`); throw new CodecError('VMDK: signature'); }
  let h = b;
  if (b.readBigUInt64LE(56) === 0xffffffffffffffffn) { for (const o of [b.length - 1024, b.length - 1536, b.length - 512]) if (o > 0 && b.toString('latin1', o, o + 4) === 'KDMV') { h = b.subarray(o, o + 512); break; } }
  const fl = h.readUInt32LE(8), cap = n64(h, 12) * 512, gs = n64(h, 20) * 512, per = h.readUInt32LE(44), gd = n64(h, 56) * 512, packed = !!(fl & 0x10000);
  return blocky('VMDK', cap, gs, (i) => {
    const gt = b.readUInt32LE(gd + Math.floor(i / per) * 4) * 512;
    if (!gt) return null;
    const g = b.readUInt32LE(gt + (i % per) * 4);
    if (g <= 1) return null;
    if (!packed) return b.subarray(g * 512, g * 512 + gs);
    const n = b.readUInt32LE(g * 512 + 8);
    return zlib.inflateSync(b.subarray(g * 512 + 12, g * 512 + 12 + n), { maxOutputLength: gs });
  }, [packed ? 'compressed grains' : 'sparse']);
}
export function vhd(b: Buffer): Disk {
  let f = b.subarray(b.length - 512);
  if (f.toString('latin1', 0, 8) !== 'conectix') f = b.subarray(0, 512);
  if (f.toString('latin1', 0, 8) !== 'conectix') throw new CodecError('VHD: signature');
  const size = n64(f, 48, false), type = f.readUInt32BE(60);
  if (type === 2) { const d = rawDisk(b.subarray(0, b.length - 512)); return { ...d, kind: 'VHD', notes: ['fixed size'] }; }
  const dh = n64(f, 16, false);
  if (b.toString('latin1', dh, dh + 8) !== 'cxsparse') throw new CodecError('VHD: dynamic header');
  const tab = n64(b, dh + 16, false), n = b.readUInt32BE(dh + 28), bs = b.readUInt32BE(dh + 32), bm = Math.ceil(bs / 512 / 8 / 512) * 512;
  return blocky('VHD', size, bs, (i) => { if (i >= n) return null; const v = b.readUInt32BE(tab + i * 4); return v === 0xffffffff ? null : b.subarray(v * 512 + bm, v * 512 + bm + bs); }, [type === 4 ? 'differencing (base image missing)' : 'dynamic']);
}
const guid = (b: Buffer, o: number) => `${b.readUInt32LE(o).toString(16).padStart(8, '0')}-${b.readUInt16LE(o + 4).toString(16).padStart(4, '0')}-${b.readUInt16LE(o + 6).toString(16).padStart(4, '0')}-${b.toString('hex', o + 8, o + 10)}-${b.toString('hex', o + 10, o + 16)}`;
export function vhdx(b: Buffer): Disk {
  let bat = 0, meta = 0;
  for (const r of [0x30000, 0x40000]) { if (b.toString('latin1', r, r + 4) !== 'regi') continue; for (let i = 0, n = b.readUInt32LE(r + 8); i < n && i < 2047; i++) { const e = r + 16 + i * 32, g = guid(b, e); if (g.startsWith('2dc27766')) bat = n64(b, e + 16); else if (g.startsWith('8b7ca206')) meta = n64(b, e + 16); } if (bat && meta) break; }
  if (!bat || !meta) throw new CodecError('VHDX: region table');
  let bs = 0, size = 0, ls = 512, parent = false;
  for (let i = 0, n = b.readUInt16LE(meta + 10); i < n; i++) { const e = meta + 32 + i * 32, g = guid(b, e), o = meta + b.readUInt32LE(e + 16); if (g.startsWith('caa16737')) { bs = b.readUInt32LE(o); parent = !!(b.readUInt32LE(o + 4) & 2); } else if (g.startsWith('2fa54224')) size = n64(b, o); else if (g.startsWith('8141bf1d')) ls = b.readUInt32LE(o); }
  if (!bs || !size) throw new CodecError('VHDX: metadata');
  const ratio = (2 ** 23 * ls) / bs;
  return blocky('VHDX', size, bs, (i) => { const e = b.readBigUInt64LE(bat + (i + Math.floor(i / ratio)) * 8), st = Number(e & 7n); return st === 6 || st === 7 ? b.subarray(Number(e >> 20n) * 2 ** 20, Number(e >> 20n) * 2 ** 20 + bs) : null; }, [parent ? 'differencing (base image missing)' : 'dynamic']);
}
export function ewf(b: Buffer): Disk {
  const tabs: { base: number; e: number; n: number; end: number }[] = [], notes: string[] = [];
  let spc = 64, bps = 512, total = 0;
  for (let p = 13, g = 0; p + 76 <= b.length && g < 100_000; g++) {
    const t = b.toString('latin1', p, p + 16).replace(/\0.*/s, ''), nx = n64(b, p + 16), sz = n64(b, p + 24), d = p + 76;
    if (t === 'volume' || t === 'disk') { spc = b.readUInt32LE(d + 8); bps = b.readUInt32LE(d + 12); total = n64(b, d + 16) * bps; }
    else if (t === 'table') tabs.push({ n: b.readUInt32LE(d), base: n64(b, d + 8), e: d + 24, end: p });
    else if (t === 'next') notes.push('continued in another segment (.E02…)');
    if (nx <= p || t === 'done' || t === 'next') break;
    void sz;
    p = nx;
  }
  if (!tabs.length) throw new CodecError('EnCase: no table');
  const cs = spc * bps, starts: number[] = [];
  let k = 0;
  for (const t of tabs) { starts.push(k); k += t.n; }
  return blocky('EnCase', total || k * cs, cs, (i) => {
    let t = tabs.length - 1;
    while (t > 0 && starts[t] > i) t--;
    const tb = tabs[t], j = i - starts[t];
    if (j >= tb.n) return null;
    const v = b.readUInt32LE(tb.e + j * 4), at = tb.base + (v & 0x7fffffff), next = j + 1 < tb.n ? tb.base + (b.readUInt32LE(tb.e + (j + 1) * 4) & 0x7fffffff) : tb.end;
    return v & 0x80000000 ? zlib.inflateSync(b.subarray(at, next), { finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: cs }) : b.subarray(at, at + cs);
  }, notes);
}
// ---------- Partitions ----------
const MBR: Record<number, string> = { 1: 'FAT12', 4: 'FAT16', 6: 'FAT16', 7: 'NTFS/exFAT', 0x0b: 'FAT32', 0x0c: 'FAT32', 0x0e: 'FAT16', 0x11: 'hidden FAT12', 0x27: 'Windows recovery', 0x82: 'Linux swap', 0x83: 'Linux', 0x8e: 'LVM', 0xa5: 'FreeBSD', 0xa8: 'macOS UFS', 0xaf: 'HFS+', 0xda: 'data', 0xee: 'GPT', 0xef: 'EFI', 0xfd: 'Linux RAID' };
const GPT: Record<string, string> = { 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b': 'EFI', 'e3c9e316-0b5c-4db8-817d-f92df00215ae': 'Microsoft reserved', 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7': 'data', 'de94bba4-06d1-4d40-a16a-bfd50179d6ac': 'Windows recovery', '0fc63daf-8483-4772-8e79-3d69d8477de4': 'Linux', '0657fd6d-a4ab-43c4-84e5-0933c84b4f4f': 'Linux swap', 'e6d6d379-f507-44c2-a23c-238f2a3df928': 'LVM', '48465300-0000-11aa-aa11-00306543ecac': 'HFS+', '7c3457ef-0000-11aa-aa11-00306543ecac': 'APFS', 'fe3a2a5d-4f32-41a7-b725-accc3285a309': 'ChromeOS kernel', '3cb8e202-3b7e-47dd-8a3c-7ff2a13cfcec': 'ChromeOS root', '21686148-6449-6e6f-744e-656564454649': 'BIOS boot', '4f68bce3-e8cd-4db1-96e7-fbcaf984b709': 'Linux x86-64 root' };
export interface Part { name: string; type: string; start: number; size: number }
/**
 * Partitions of a medium (GPT, Apple Partition Map, MBR with its extended partitions). What is left out or cut is said
 * in `notes`: entries beyond the bounds, a partition starting or running past the end of the image (truncated image),
 * an extended partition chain looping back or nested too deep.
 */
export function partitions(d: Disk): Part[] & { notes: string[] } {
  const out = Object.assign([] as Part[], { notes: [] as string[] }), s0 = d.read(0, 512);
  const size = (n: number) => (n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GiB` : n >= 2 ** 20 ? `${(n / 2 ** 20).toFixed(1)} MiB` : plural(n, 'byte'));
  const add = (p: Part) => {
    if (p.start >= d.size) { out.notes.push(`${p.name} (${p.type}) starts past the end of the image (truncated image?): not listed`); return; }
    if (p.start + p.size > d.size) { out.notes.push(`${p.name} (${p.type}) runs past the end of the image: cut to the ${size(d.size - p.start)} present of ${size(p.size)}`); p = { ...p, size: d.size - p.start }; }
    out.push(p);
  };
  for (const ss of [512, 4096]) {
    const h = d.read(ss, 512);
    if (h.toString('latin1', 0, 8) !== 'EFI PART') continue;
    const at = n64(h, 72) * ss, n = Math.min(1024, h.readUInt32LE(80)), es = h.readUInt32LE(84);
    if (es < 128 || es > 4096) break;
    if (h.readUInt32LE(80) > n) out.notes.push(`${plural(h.readUInt32LE(80), 'GPT entry', 'GPT entries')} announced: the first 1,024 read`);
    const t = d.read(at, n * es);
    for (let i = 0; i < n; i++) { const e = i * es; if (t.readBigUInt64LE(e) === 0n && t.readBigUInt64LE(e + 8) === 0n) continue; const a = n64(t, e + 32), z = n64(t, e + 40), g = guid(t, e), name = t.toString('utf16le', e + 56, e + 128).replace(/\0.*/s, ''); if (z >= a) add({ name: name || `partition${i + 1}`, type: GPT[g] ?? g, start: a * ss, size: (z - a + 1) * ss }); }
    return out;
  }
  if (s0.toString('latin1', 0, 2) === 'ER') { // Apple Partition Map
    const bs = s0.readUInt16BE(2) || 512;
    let n = 1;
    for (let i = 1; i <= n && i < 128; i++) { const e = d.read(i * bs, 512); if (e.toString('latin1', 0, 2) !== 'PM') break; n = e.readUInt32BE(4); const z = (o: number) => e.toString('latin1', o, o + 32).replace(/\0.*/s, ''); add({ name: z(16) || z(48), type: z(48), start: e.readUInt32BE(8) * bs, size: e.readUInt32BE(12) * bs }); }
    if (n > 127) out.notes.push(`${plural(n, 'partition map entry', 'partition map entries')} announced: the first 127 read`);
    return out;
  }
  if (s0.readUInt16LE(510) !== 0xaa55) return out;
  // Extended boot records chained: one met again (damaged table looping back) is not read twice
  const ebrs = new Set<number>();
  const one = (s: Buffer, base: number, ext: number, depth: number): void => {
    for (let i = 0; i < 4; i++) {
      const e = 446 + i * 16, ty = s[e + 4], lba = s.readUInt32LE(e + 8), n = s.readUInt32LE(e + 12);
      if (!ty || !n) continue;
      if (ty === 5 || ty === 0x0f || ty === 0x85) {
        const at = (depth ? ext : 0) + lba;
        if (depth >= 64) out.notes.push(`an extended partition at sector ${at} nested deeper than 64 levels: not read`);
        else if (ebrs.has(at)) out.notes.push(`the extended partition chain loops back to sector ${at} (damaged table): not followed again`);
        else { ebrs.add(at); const sub = d.read(at * 512, 512); if (sub.readUInt16LE(510) === 0xaa55) one(sub, at, depth ? ext : lba, depth + 1); else out.notes.push(`the extended boot record at sector ${at} has no signature: its partitions not read`); }
        continue;
      }
      add({ name: `partition${out.length + 1}`, type: MBR[ty] ?? `type 0x${ty.toString(16)}`, start: (base + lba) * 512, size: n * 512 });
    }
  };
  one(s0, 0, 0, 0);
  return out;
}
const safe = (s: string) => s.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim() || 'partition';
/** Content of a medium: its partitions, or the whole image if there are none. */
export function diskArchive(type: string, d: Disk): Archive {
  const all = partitions(d), ps = all.filter((p) => p.type !== 'GPT' && p.size > 0), seen = new Map<string, number>(), human = (n: number) => (n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GiB` : `${(n / 2 ** 20).toFixed(1)} MiB`);
  const rd = (o: number, n: number) => () => { if (n > LIM) throw new CodecError(`partition too large to be read in one block (${human(n)})`); return d.read(o, n); };
  const entries: Entry[] = ps.map((p) => { const s = safe(p.name), k = seen.get(s) ?? 0; seen.set(s, k + 1); return { path: `${s}${k ? `_${k + 1}` : ''}.img`, size: p.size, method: p.type, read: rd(p.start, p.size) }; });
  if (!entries.length || d.kind !== 'raw') entries.push({ path: 'disk.raw', size: d.size, method: 'whole image', read: rd(0, d.size) });
  return { type, entries, notes: [...(d.kind !== 'raw' ? [`${d.kind}, ${human(d.size)}`] : []), ...d.notes, ps.length ? `${plural(ps.length, 'partition')}` : 'no partition table', ...all.notes] };
}
