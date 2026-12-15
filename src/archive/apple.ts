// Apple disk images: DMG (UDIF), HFS+ and APFS file systems (transparent compression included), IM4P / IMG4.
import * as C from './codecs.ts';
import { adc } from './lz.ts';
import { lzfse, lzvn, lzss, isLzfse } from './lzfse.ts';
import { partitions, rawDisk, type Disk } from './disk.ts';
import { parsePlist } from '../formats/serial.ts';
import { WalkGaps } from './walk.ts';
import type { Archive, Entry } from './archive.ts';

const none = () => Buffer.alloc(0), LIM = 2 ** 31 - 4096, n64 = (b: Buffer, o: number) => Number(b.readBigUInt64BE(o)), n64le = (b: Buffer, o: number) => Number(b.readBigUInt64LE(o));
// ---------- Transparent compression (decmpfs) ----------
/** “attr”: content of com.apple.decmpfs; “rsrc”: resource fork. */
function decmpfs(attr: Buffer, rsrc: () => Buffer): Buffer {
  const type = attr.readUInt32LE(4), size = n64le(attr, 8), body = attr.subarray(16);
  if (size > LIM) throw new C.CodecError('file too large');
  const one = (d: Buffer, n: number, k: number): Buffer => { if (!d.length) return Buffer.alloc(0); if (k === 3 || k === 4) return (d[0] & 15) === 15 ? d.subarray(1) : C.inflateTolerant(d, 'zlib'); if (k === 7 || k === 8) return d[0] === 6 ? d.subarray(1) : lzvn(d, n); if (k === 11 || k === 12) return d[0] === 6 && !isLzfse(d) ? d.subarray(1) : lzfse(d); return d; };
  if (type === 1) return body.subarray(0, size);
  if (type === 3 || type === 7 || type === 11 || type === 9) return one(body, size, type === 9 ? 1 : type).subarray(0, size);
  const r = rsrc(), out: Buffer[] = [];
  if (type === 4) { // zlib blocks in the “cmpf” resource
    const at = r.readUInt32BE(0) + 4, n = r.readUInt32LE(at);
    for (let i = 0; i < n; i++) { const o = r.readUInt32LE(at + 4 + i * 8), l = r.readUInt32LE(at + 8 + i * 8); out.push(one(r.subarray(at + o, at + o + l), 65536, 4)); }
  } else if (type === 8 || type === 12 || type === 10) {
    const n = r.readUInt32LE(0) / 4 - 1;
    for (let i = 0; i < n; i++) out.push(one(r.subarray(r.readUInt32LE(i * 4), r.readUInt32LE(i * 4 + 4)), Math.min(65536, size - i * 65536), type === 10 ? 1 : type));
  } else throw new C.CodecError(`Apple compression ${type} not supported`);
  return Buffer.concat(out).subarray(0, size);
}

// ---------- HFS+ ----------
export function hfsPlus(b: Buffer): Archive {
  const V = 1024, sig = b.toString('latin1', V, V + 2);
  if (sig === 'BD') { // HFS wrapper
    const bs = b.readUInt32BE(V + 20), first = b.readUInt16BE(V + 28), st = b.readUInt16BE(V + 126);
    return hfsPlus(b.subarray(first * 512 + st * bs));
  }
  if (sig !== 'H+' && sig !== 'HX') throw new C.CodecError('HFS+: signature');
  const bs = b.readUInt32BE(V + 40), entries: Entry[] = [];
  interface Fork { size: number; ext: [number, number][] }
  const exts = (o: number, x = b): [number, number][] => Array.from({ length: 8 }, (_, i): [number, number] => [x.readUInt32BE(o + i * 8), x.readUInt32BE(o + i * 8 + 4)]).filter((e) => e[1]);
  const fork = (o: number, x = b): Fork => ({ size: n64(x, o), ext: exts(o + 16, x) });
  const readExt = (f: Fork, over: [number, number][] = []): Buffer => { if (f.size > LIM) throw new C.CodecError('file too large'); const out: Buffer[] = []; let left = f.size; for (const [s, n] of [...f.ext, ...over]) { if (left <= 0) break; const k = Math.min(left, n * bs); out.push(b.subarray(s * bs, s * bs + k)); left -= k; } if (left > 0) throw new C.CodecError('missing extents'); return Buffer.concat(out); };
  /** Leaves of a B-tree: key and value. */
  const leaves = function* (t: Buffer): Generator<[Buffer, Buffer]> {
    if (t.length < 512) return;
    const ns = t.readUInt16BE(32);
    let n = t.readUInt32BE(24);
    for (let g = 0; n && g < 10_000_000; g++) {
      const nd = t.subarray(n * ns, (n + 1) * ns);
      if (nd.length < ns || nd.readInt8(8) !== -1) break;
      const c = nd.readUInt16BE(10);
      for (let i = 0; i < c; i++) { const a = nd.readUInt16BE(ns - 2 * (i + 1)), e = nd.readUInt16BE(ns - 2 * (i + 2)), kl = nd.readUInt16BE(a); let v = a + 2 + kl; v += v & 1; yield [nd.subarray(a, a + 2 + kl), nd.subarray(v, e)]; }
      n = nd.readUInt32BE(0);
    }
  };
  // Overflow extents: (file, fork) → continuation
  const over = new Map<string, [number, [number, number][]][]>();
  try { for (const [k, v] of leaves(readExt(fork(V + 192)))) { const id = `${k.readUInt32BE(4)}:${k[2]}`, l = over.get(id) ?? []; l.push([k.readUInt32BE(8), exts(0, v)]); over.set(id, l); } } catch { /* unreadable overflow file */ }
  const rest = (id: number, rs = false) => (over.get(`${id}:${rs ? 255 : 0}`) ?? []).sort((x, y) => x[0] - y[0]).flatMap((x) => x[1]);
  const attr = new Map<number, Buffer>();
  try { const af = fork(V + 352); if (af.size) for (const [k, v] of leaves(readExt(af, rest(8)))) { const nl = k.readUInt16BE(12), nm = Buffer.from(k.subarray(14, 14 + nl * 2)).swap16().toString('utf16le'); if (nm === 'com.apple.decmpfs' && v.readUInt32BE(0) === 0x10) attr.set(k.readUInt32BE(4), v.subarray(16, 16 + v.readUInt32BE(12))); } } catch { /* unreadable attributes */ }
  interface Item { id: number; parent: number; name: string; dir: boolean; v: Buffer }
  const items: Item[] = [], byId = new Map<number, Item>();
  for (const [k, v] of leaves(readExt(fork(V + 272), rest(4)))) { const t = v.readInt16BE(0); if (t !== 1 && t !== 2) continue; const nl = k.readUInt16BE(6), it: Item = { parent: k.readUInt32BE(2), name: Buffer.from(k.subarray(8, 8 + nl * 2)).swap16().toString('utf16le').replace(/\//g, ':'), id: v.readUInt32BE(8), dir: t === 1, v }; items.push(it); if (it.dir) byId.set(it.id, it); }
  const root = items.find((x) => x.parent === 1), priv = items.find((x) => x.dir && x.name.startsWith('\0\0\0\0HFS+ Private Data')), inode = new Map<number, Item>();
  for (const it of items) if (priv && it.parent === priv.id) { const m = it.name.match(/^iNode(\d+)$/); if (m) inode.set(Number(m[1]), it); }
  const path = (it: Item): string => { const p = [it.name]; let c = byId.get(it.parent); for (let g = 0; c && c !== root && g < 100; g++) { p.unshift(c.name); c = byId.get(c.parent); } return p.join('/'); };
  const read = (it: Item): Buffer => {
    const v = it.v, a = attr.get(it.id), rs = () => readExt(fork(168, v), rest(it.id, true));
    if (a && v[41] & 0x20) return decmpfs(a, rs);
    return readExt(fork(88, v), rest(it.id));
  };
  for (const it of items) {
    if (it === root || it === priv || (priv && it.parent === priv.id) || it.name.startsWith('\0') || it.name.startsWith('.HFS+ Private')) continue;
    const q = path(it), mode = it.v.readUInt16BE(42);
    if (it.dir) { entries.push({ path: q, size: 0, dir: true, mode, read: none }); continue; }
    const hard = it.v.toString('latin1', 48, 56) === 'hlnkhfs+' ? inode.get(it.v.readUInt32BE(44)) : undefined, real = hard ?? it, a = attr.get(real.id), comp = !!(a && real.v[41] & 0x20);
    if ((mode & 0xf000) === 0xa000) { let l = '?'; try { l = read(it).toString('utf8'); } catch { /* unreadable link */ } entries.push({ path: q, size: 0, link: l, mode, read: none }); continue; }
    entries.push({ path: q, size: comp ? n64le(a!, 8) : n64(real.v, 88), mode, method: comp ? `compressed (${a!.readUInt32LE(4)})` : undefined, read: () => read(real) });
    const rsize = n64(it.v, 168);
    if (rsize && !comp) entries.push({ path: `${q}._namedfork/rsrc`, size: rsize, method: 'resource fork', read: () => readExt(fork(168, real.v), rest(real.id, true)) });
  }
  return { type: 'hfsplus', entries, notes: [`volume ${root?.name ?? ''}, ${bs}-byte blocks`] };
}

// ---------- APFS ----------
export function apfs(b: Buffer): Archive {
  if (b.toString('latin1', 32, 36) !== 'NXSB') throw new C.CodecError('APFS: signature');
  const bs = b.readUInt32LE(36), blk = (n: number): Buffer => { const x = b.subarray(n * bs, (n + 1) * bs); if (x.length < bs) throw new C.CodecError('APFS: block outside the image'); return x; }, entries: Entry[] = [], notes: string[] = [];
  // Most recent checkpoint
  let nx = blk(0);
  const db = n64le(nx, 112), dn = nx.readUInt32LE(104) & 0x7fffffff;
  for (let i = 0; i < dn && i < 10_000; i++) { try { const x = blk(db + i); if (x.toString('latin1', 32, 36) === 'NXSB' && x.readBigUInt64LE(16) > nx.readBigUInt64LE(16)) nx = x; } catch { break; } }
  // B-tree nodes left out: deeper than 16 levels, or unreadable (outside the image, missing from the object map)
  let treeDeep = 0, treeBad = 0;
  /** B-tree: walk of the leaves; “child” translates a node reference. */
  const tree = function* (rootBlock: Buffer, child: (oid: number) => Buffer, depth = 0): Generator<[Buffer, Buffer]> {
    const nd = rootBlock, fl = nd.readUInt16LE(32), n = nd.readUInt32LE(36), to = 56 + nd.readUInt16LE(40), ka = to + nd.readUInt16LE(42), end = fl & 1 ? bs - 40 : bs, fixed = !!(fl & 4), leaf = !!(fl & 2);
    if (depth > 16) { treeDeep++; return; }
    for (let i = 0; i < n; i++) {
      let ko: number, kl: number, vo: number, vl: number;
      if (fixed) { ko = nd.readUInt16LE(to + i * 4); vo = nd.readUInt16LE(to + i * 4 + 2); kl = 16; vl = leaf ? 16 : 8; } else { ko = nd.readUInt16LE(to + i * 8); kl = nd.readUInt16LE(to + i * 8 + 2); vo = nd.readUInt16LE(to + i * 8 + 4); vl = nd.readUInt16LE(to + i * 8 + 6); }
      if (vo === 0xffff) continue;
      const k = nd.subarray(ka + ko, ka + ko + kl), v = nd.subarray(end - vo, end - vo + vl);
      if (leaf) yield [k, v]; else { let c: Buffer; try { c = child(n64le(v, 0)); } catch { treeBad++; continue; } yield* tree(c, child, depth + 1); }
    }
  };
  const omap = (block: number): Map<number, number> => { const m = new Map<number, number>(), xid = new Map<number, number>(); for (const [k, v] of tree(blk(n64le(blk(block), 48)), (o) => blk(o))) { const o = n64le(k, 0), x = n64le(k, 8); if ((xid.get(o) ?? -1) <= x) { xid.set(o, x); m.set(o, n64le(v, 8)); } } return m; };
  const top = omap(n64le(nx, 160)), vols: number[] = [];
  for (let i = 0; i < 100; i++) { const o = n64le(nx, 184 + i * 8); if (o) vols.push(o); }
  for (const vo of vols) {
    const at = top.get(vo);
    if (at === undefined) continue;
    const vs = blk(at), name = vs.toString('utf8', 704, 960).replace(/\0.*/s, ''), incompat = n64le(vs, 56), hashed = !!(incompat & 9), flags = n64le(vs, 264);
    if (vs.toString('latin1', 32, 36) !== 'APSB') continue;
    notes.push(`volume ${name}`);
    if (!(flags & 1)) notes.push(`${name}: encrypted content`);
    let map: Map<number, number>;
    try { map = omap(n64le(vs, 128)); } catch (e: any) { notes.push(`${name}: ${e.message}`); continue; }
    const node = (o: number) => { const p = map.get(o); if (p === undefined) throw new C.CodecError('APFS: node missing'); return blk(p); };
    interface Ino { parent: number; priv: number; mode: number; size: number; flags: number; mtime: number; name?: string }
    const ino = new Map<number, Ino>(), dir = new Map<number, { name: string; id: number; type: number }[]>(), ext = new Map<number, { at: number; len: number; pb: number }[]>(), xa = new Map<number, Map<string, { data?: Buffer; stream?: number; size?: number }>>();
    try {
      for (const [k, v] of tree(node(n64le(vs, 136)), node)) {
        const raw = k.readBigUInt64LE(0), id = Number(raw & 0x0fffffffffffffffn), ty = Number(raw >> 60n);
        if (ty === 3) {
          const x: Ino = { parent: n64le(v, 0), priv: n64le(v, 8), mtime: n64le(v, 24) / 1e9, flags: v.readUInt32LE(68), mode: v.readUInt16LE(80), size: 0 };
          if (v.length > 96) { const nx2 = v.readUInt16LE(92); let p = 96 + nx2 * 4; for (let i = 0; i < nx2; i++) { const t = v[96 + i * 4], l = v.readUInt16LE(98 + i * 4); if (t === 8 && p + 8 <= v.length) x.size = n64le(v, p); else if (t === 4) x.name = v.toString('utf8', p, p + l).replace(/\0.*/s, ''); p += (l + 7) & ~7; } }
          ino.set(id, x);
        } else if (ty === 9) { const nl = hashed ? k.readUInt32LE(8) & 0x3ff : k.readUInt16LE(8), o = hashed ? 12 : 10, nm = k.toString('utf8', o, o + nl).replace(/\0.*/s, ''), l = dir.get(id) ?? []; l.push({ name: nm, id: n64le(v, 0), type: v.readUInt16LE(16) & 15 }); dir.set(id, l); }
        else if (ty === 8) { const l = ext.get(id) ?? []; l.push({ at: n64le(k, 8), len: Number(v.readBigUInt64LE(0) & 0x00ffffffffffffffn), pb: n64le(v, 8) }); ext.set(id, l); }
        else if (ty === 4) { const nl = k.readUInt16LE(8), nm = k.toString('utf8', 10, 10 + nl).replace(/\0.*/s, ''), f = v.readUInt16LE(0), dl = v.readUInt16LE(2), m = xa.get(id) ?? new Map(); m.set(nm, f & 2 ? { data: v.subarray(4, 4 + dl) } : { stream: n64le(v, 4), size: n64le(v, 12) }); xa.set(id, m); }
      }
    } catch (e: any) { notes.push(`${name}: reading interrupted (${e.message})`); }
    const stream = (id: number, size: number): Buffer => { if (size > LIM) throw new C.CodecError('file too large'); const out = Buffer.alloc(size); for (const e of ext.get(id) ?? []) if (e.pb && e.at < size) b.copy(out, e.at, e.pb * bs, e.pb * bs + Math.min(e.len, size - e.at)); return out; };
    const xattr = (id: number, n: string): Buffer | undefined => { const x = xa.get(id)?.get(n); return x ? x.data ?? stream(x.stream!, x.size!) : undefined; };
    const pre = vols.length > 1 ? `${name}/` : '', seen = new Set<number>(), wg = new WalkGaps(100, 1_000_000);
    const walk = (id: number, path: string, d: number): void => {
      if (!wg.enter(d, entries.length) || wg.again(seen, id)) return;
      for (const e of dir.get(id) ?? []) {
        const x = ino.get(e.id), q = path ? `${path}/${e.name}` : e.name;
        if (!x) { entries.push({ path: pre + q, size: 0, read: () => { throw new C.CodecError('node missing'); } }); continue; }
        if (e.type === 4) { entries.push({ path: pre + q, size: 0, dir: true, mode: x.mode, mtime: x.mtime, read: none }); walk(e.id, q, d + 1); continue; }
        if (e.type === 10) { entries.push({ path: pre + q, size: 0, link: xattr(e.id, 'com.apple.fs.symlink')?.toString('utf8').replace(/\0.*/s, '') ?? '?', mode: x.mode, read: none }); continue; }
        const cmp = x.flags & 0x20 ? xattr(e.id, 'com.apple.decmpfs') : undefined;
        entries.push({ path: pre + q, size: cmp ? n64le(cmp, 8) : x.size, mode: x.mode, mtime: x.mtime, method: cmp ? `compressed (${cmp.readUInt32LE(4)})` : undefined, read: () => (cmp ? decmpfs(cmp, () => xattr(e.id, 'com.apple.ResourceFork') ?? none()) : stream(x.priv, x.size)) });
      }
    };
    walk(2, '', 0);
    notes.push(...wg.notes().map((n) => `${name}: ${n}`));
  }
  if (treeDeep) notes.push(`${treeDeep} B-tree nodes deeper than 16 levels not read (damaged image)`);
  if (treeBad) notes.push(`${treeBad} B-tree nodes unreadable (outside the image or missing from the object map): their records not read`);
  return { type: 'apfs', entries, notes };
}

// ---------- DMG ----------
/** Medium rebuilt from a UDIF image, partition by partition. */
/**
 * The kind a partition name ends with, "(...)" before a ":..." if any, trimmed: what
 * name.match(/\(([^():]+)\s*(?::[^)]*)?\)\s*$/)?.[1]?.trim() ?? '' gives, in one pass. The final ")" must close it with
 * no other ")" in between, so only the "(" after the previous ")" can start it; from each, the text runs to the first
 * "(", ")" or ":", and the next try starts there.
 */
export function parenKind(name: string): string {
  const end = name.trimEnd().length - 1;
  if (end < 0 || name[end] !== ')') return '';
  for (let p = name.indexOf('(', name.lastIndexOf(')', end - 1) + 1); p >= 0 && p < end; ) {
    let q = p + 1;
    while (name[q] !== '(' && name[q] !== ')' && name[q] !== ':') q++;
    if (q > p + 1 && name[q] !== '(') return name.slice(p + 1, q).trim();
    p = name.indexOf('(', q);
  }
  return '';
}
export function dmg(b: Buffer): Archive {
  const k = b.subarray(b.length - 512), entries: Entry[] = [], notes: string[] = [];
  if (k.toString('latin1', 0, 4) !== 'koly') { // raw image
    const d = rawDisk(b), ps = partitions(d);
    if (ps.length) return fromDisk(d, 'dmg');
    throw new C.CodecError('DMG: signature missing');
  }
  const dfo = n64(k, 24), po = n64(k, 216), pl = n64(k, 224), plist: any = po ? parsePlist(b.subarray(po, po + pl)) : null, blkx: any[] = plist?.['resource-fork']?.blkx ?? [];
  if (!blkx.length) throw new C.CodecError('DMG: block table missing');
  for (const x of blkx) {
    const m: Buffer = Buffer.isBuffer(x.Data) ? x.Data : Buffer.from(x.Data ?? '', 'base64');
    if (m.length < 204 || m.toString('latin1', 0, 4) !== 'mish') continue;
    const total = n64(m, 16) * 512, base = n64(m, 24), n = m.readUInt32BE(200), name = String(x.Name ?? x['CFName'] ?? 'partition');
    let cache: Buffer | null = null;
    const build = (): Buffer => {
      if (cache) return cache;
      if (total > LIM) throw new C.CodecError('partition too large');
      const out = Buffer.alloc(total);
      for (let i = 0; i < n; i++) {
        const o = 204 + i * 40, ty = m.readUInt32BE(o), so = n64(m, o + 8) * 512, sn = n64(m, o + 16) * 512, co = dfo + base + n64(m, o + 24), cl = n64(m, o + 32), raw = b.subarray(co, co + cl);
        if (ty === 0xffffffff) break;
        if (ty === 0 || ty === 2 || ty === 0x7ffffffe || !sn) continue;
        let d: Buffer;
        switch (ty) { case 1: d = raw; break; case 0x80000004: d = adc(raw, sn); break; case 0x80000005: d = C.inflateTolerant(raw, 'zlib'); break; case 0x80000006: d = C.bunzip2(raw); break; case 0x80000007: d = lzfse(raw); break; case 0x80000008: d = C.xz(raw); break; default: throw new C.CodecError(`DMG: block 0x${ty.toString(16)}`); }
        d.copy(out, so, 0, Math.min(d.length, sn));
      }
      return (cache = out);
    };
    const kind = parenKind(name);
    if (/Apple_(Free|partition_map|Driver|Boot|MBR)|GPT|Protective|Driver Descriptor/i.test(name) && total < 1 << 24) continue;
    const clean = name.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim();
    // The files of the partition are listed directly; the image remains accessible
    let inner: Archive | null = null;
    if (total && total <= LIM) { try { const img = build(), sig = img.toString('latin1', 1024, 1026); if (sig === 'H+' || sig === 'HX' || sig === 'BD') inner = hfsPlus(img); else if (img.toString('latin1', 32, 36) === 'NXSB') inner = apfs(img); else { const ps = partitions(rawDisk(img)); if (ps.length) inner = fromDisk(rawDisk(img), 'dmg'); } } catch (e: any) { notes.push(`${clean}: ${e.message}`); } }
    if (inner) { for (const e of inner.entries) entries.push(e); notes.push(...inner.notes); if (entries.length > 4) cache = cache as Buffer | null; }
    entries.push({ path: `_image/${clean || 'partition'}.img`, size: total, method: kind || 'partition', read: build });
  }
  return { type: 'dmg', entries, notes };
}
function fromDisk(d: Disk, type: string): Archive {
  const entries: Entry[] = [], ps = partitions(d), notes: string[] = [...ps.notes];
  for (const p of ps) {
    if (!/HFS|APFS|Apple_HFS|Apple_APFS/i.test(p.type)) continue;
    if (p.size > LIM) notes.push(`${p.name}: ${(p.size / 2 ** 30).toFixed(1)} GiB, its file system read from the first 2 GiB only`);
    try { const img = d.read(p.start, Math.min(p.size, LIM)), a = img.toString('latin1', 32, 36) === 'NXSB' ? apfs(img) : hfsPlus(img); entries.push(...a.entries); notes.push(...a.notes); } catch (e: any) { notes.push(`${p.name}: ${e.message}`); }
    entries.push({ path: `_image/${p.name.replace(/[\\/:*?"<>|]/g, '_')}.img`, size: p.size, method: p.type, read: () => d.read(p.start, p.size) });
  }
  return { type, entries, notes };
}

// ---------- IM4P / IMG4 ----------
interface Der { tag: number; from: number; to: number; kids: Der[] }
function der(b: Buffer, p: number, end: number, depth = 0): Der[] {
  const out: Der[] = [];
  while (p + 2 <= end) {
    const tag = b[p];
    let q = p + 1;
    if ((tag & 31) === 31) while (b[q++] & 0x80);
    let len = b[q++];
    if (len & 0x80) { const n = len & 0x7f; if (n > 6) break; len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[q++]; }
    if (q + len > end) break;
    out.push({ tag, from: q, to: q + len, kids: tag & 0x20 && depth < 12 ? der(b, q, q + len, depth + 1) : [] });
    p = q + len;
  }
  return out;
}
export function im4p(b: Buffer): Archive {
  const root = der(b, 0, b.length)[0], entries: Entry[] = [], notes: string[] = [], txt = (d: Der) => b.toString('latin1', d.from, d.to);
  const one = (s: Der): void => {
    const [, type, desc, data] = s.kids;
    if (!data) return;
    const name = txt(type), raw = b.subarray(data.from, data.to), comp = s.kids.slice(4).find((k) => k.tag === 0x30 && k.kids.length === 2 && k.kids[0].tag === 2), kbag = s.kids.slice(4).find((k) => k.tag === 4);
    notes.push(`${name}: ${txt(desc)}${kbag ? ' (encrypted: key bag present)' : ''}`);
    entries.push({ path: `${name}.raw`, size: raw.length, method: 'raw payload', encrypted: !!kbag || undefined, read: () => raw });
    const cz = raw.toString('latin1', 0, 8) === 'complzss';
    if (cz || isLzfse(raw)) entries.push({ path: `${name}.bin`, size: cz ? raw.readUInt32BE(12) : comp ? b.readUIntBE(comp.kids[1].from, Math.min(6, comp.kids[1].to - comp.kids[1].from)) : 0, method: cz ? 'LZSS' : 'LZFSE', read: () => (cz ? lzss(raw.subarray(0x180, 0x180 + raw.readUInt32BE(16)), raw.readUInt32BE(12)) : lzfse(raw)) });
  };
  const walk = (d: Der, depth = 0): void => { if (d.kids[0]?.tag === 0x16 && txt(d.kids[0]) === 'IM4P') { one(d); return; } if (depth < 8) for (const k of d.kids) walk(k, depth + 1); };
  if (root) walk(root);
  if (!entries.length) throw new C.CodecError('IM4P: payload missing');
  return { type: 'im4p', entries, notes };
}
/** Sparse image (.sparseimage): bands stored in write order. */
export function sparseImage(b: Buffer): Archive {
  if (b.toString('latin1', 0, 4) !== 'sprs') throw new C.CodecError('sparseimage: signature');
  const bs = b.readUInt32BE(8) * 512, total = b.readUInt32BE(16) * 512, map = new Map<number, number>();
  for (let i = 0; 64 + i * 4 < 4096; i++) { const v = b.readUInt32BE(64 + i * 4); if (v) map.set(v - 1, i); }
  if (total > LIM) throw new C.CodecError('image too large');
  const out = Buffer.alloc(total);
  for (const [band, i] of map) if (band * bs < total) b.copy(out, band * bs, 4096 + i * bs, Math.min(b.length, 4096 + (i + 1) * bs));
  const a = out.toString('latin1', 1024, 1026) === 'H+' || out.toString('latin1', 1024, 1026) === 'HX' ? hfsPlus(out) : out.toString('latin1', 32, 36) === 'NXSB' ? apfs(out) : fromDisk(rawDisk(out), 'sparseimage');
  a.entries.push({ path: '_image/disk.raw', size: total, method: 'whole image', read: () => out });
  return { ...a, type: 'sparseimage' };
}
