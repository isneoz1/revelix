// Conversion d'un MP4 fragmenté (sortie de MediaRecorder : moov vide puis moof/mdat) en MP4 classique : tables
// d'échantillons complètes, durée exacte, moov placé avant les données (lecture immédiate et déplacement libre dans
// un navigateur). Une seule piste vidéo, données recopiées sans réencodage.

interface Box { type: string; start: number; size: number; head: number }
function boxes(b: Buffer, start: number, end: number): Box[] {
  const out: Box[] = [];
  for (let p = start; p + 8 <= end;) {
    let size = b.readUInt32BE(p), head = 8;
    const type = b.toString('latin1', p + 4, p + 8);
    if (size === 1) { size = Number(b.readBigUInt64BE(p + 8)); head = 16; } else if (size === 0) size = end - p;
    if (size < head || p + size > end) throw new Error(`boîte MP4 invalide ${type} en ${p}`);
    out.push({ type, start: p, size, head });
    p += size;
  }
  return out;
}
const kids = (b: Buffer, x: Box) => boxes(b, x.start + x.head, x.start + x.size);
const find = (b: Buffer, list: Box[], path: string[]): Box | undefined => { let cur: Box | undefined, l = list; for (const t of path) { cur = l.find((q) => q.type === t); if (!cur) return undefined; l = kids(b, cur); } return cur; };
const u32 = (v: number) => { const x = Buffer.alloc(4); x.writeUInt32BE(v >>> 0); return x; };
const u64 = (v: number) => { const x = Buffer.alloc(8); x.writeBigUInt64BE(BigInt(v)); return x; };
const box = (type: string, ...parts: Buffer[]) => { const body = Buffer.concat(parts); return Buffer.concat([u32(body.length + 8), Buffer.from(type, 'latin1'), body]); };
const full = (type: string, version: number, flags: number, ...parts: Buffer[]) => box(type, u32(((version & 0xff) << 24) | (flags & 0xffffff)), ...parts);
const raw = (b: Buffer, x: Box) => b.subarray(x.start, x.start + x.size);

/** Durée d'une boîte mvhd/mdhd/tkhd mise à jour (versions 0 et 1). */
function withDuration(b: Buffer, x: Box, duration: number): Buffer {
  const o = Buffer.from(raw(b, x)), v = o[x.head], base = x.head + 4;
  const at = x.type === 'tkhd' ? (v ? base + 8 + 8 + 4 + 4 : base + 4 + 4 + 4 + 4) : (v ? base + 8 + 8 + 4 : base + 4 + 4 + 4);
  if (v) o.writeBigUInt64BE(BigInt(duration), at); else o.writeUInt32BE(Math.min(duration, 0xffffffff), at);
  return o;
}

export function defragment(b: Buffer): { mp4: Buffer; seconds: number; samples: number } {
  const top = boxes(b, 0, b.length), moov = top.find((q) => q.type === 'moov');
  if (!moov) throw new Error('moov absent');
  const mk = kids(b, moov), trak = mk.find((q) => q.type === 'trak')!, mvhd = mk.find((q) => q.type === 'mvhd')!;
  const tk = kids(b, trak), tkhd = tk.find((q) => q.type === 'tkhd')!, mdia = tk.find((q) => q.type === 'mdia')!;
  const md = kids(b, mdia), mdhd = md.find((q) => q.type === 'mdhd')!, hdlr = md.find((q) => q.type === 'hdlr')!, minf = md.find((q) => q.type === 'minf')!;
  const mi = kids(b, minf), stbl = mi.find((q) => q.type === 'stbl')!, stsd = kids(b, stbl).find((q) => q.type === 'stsd')!;
  const trex = find(b, mk, ['mvex', 'trex']);
  const mdv = b[mdhd.start + mdhd.head], timescale = b.readUInt32BE(mdhd.start + mdhd.head + 4 + (mdv ? 16 : 8));
  const mvv = b[mvhd.start + mvhd.head], movieScale = b.readUInt32BE(mvhd.start + mvhd.head + 4 + (mvv ? 16 : 8));
  const dDur = trex ? b.readUInt32BE(trex.start + trex.head + 12) : 0, dSize = trex ? b.readUInt32BE(trex.start + trex.head + 16) : 0, dFlags = trex ? b.readUInt32BE(trex.start + trex.head + 20) : 0;
  const S: { off: number; size: number; dur: number; sync: boolean; cts: number }[] = [];
  for (const moof of top.filter((q) => q.type === 'moof')) {
    for (const traf of kids(b, moof).filter((q) => q.type === 'traf')) {
      const tr = kids(b, traf), tfhd = tr.find((q) => q.type === 'tfhd')!;
      const tf = b.readUInt32BE(tfhd.start + tfhd.head) & 0xffffff;
      let p = tfhd.start + tfhd.head + 8, base = moof.start, fDur = dDur, fSize = dSize, fFlags = dFlags;
      if (tf & 0x1) { base = Number(b.readBigUInt64BE(p)); p += 8; }
      if (tf & 0x2) p += 4;
      if (tf & 0x8) { fDur = b.readUInt32BE(p); p += 4; }
      if (tf & 0x10) { fSize = b.readUInt32BE(p); p += 4; }
      if (tf & 0x20) { fFlags = b.readUInt32BE(p); p += 4; }
      let next = base;
      for (const trun of tr.filter((q) => q.type === 'trun')) {
        let q = trun.start + trun.head;
        const fl = b.readUInt32BE(q) & 0xffffff, ver = b[q]; q += 4;
        const n = b.readUInt32BE(q); q += 4;
        let off = next;
        if (fl & 0x1) { off = base + b.readInt32BE(q); q += 4; }
        let first: number | undefined;
        if (fl & 0x4) { first = b.readUInt32BE(q); q += 4; }
        for (let i = 0; i < n; i++) {
          let dur = fDur, size = fSize, flags = i === 0 && first !== undefined ? first : fFlags, cts = 0;
          if (fl & 0x100) { dur = b.readUInt32BE(q); q += 4; }
          if (fl & 0x200) { size = b.readUInt32BE(q); q += 4; }
          if (fl & 0x400) { flags = b.readUInt32BE(q); q += 4; }
          if (fl & 0x800) { cts = ver ? b.readInt32BE(q) : b.readUInt32BE(q); q += 4; }
          S.push({ off, size, dur, sync: !(flags & 0x10000), cts });
          off += size;
        }
        next = off;
      }
    }
  }
  if (!S.length) throw new Error('aucun échantillon');
  const total = S.reduce((a, s) => a + s.dur, 0), movieDur = Math.round((total * movieScale) / timescale);
  // Tables d'échantillons : un échantillon par bloc (stco), durées et décalages en plages
  const runs = (vals: number[]) => { const r: [number, number][] = []; for (const v of vals) { const l = r[r.length - 1]; if (l && l[1] === v) l[0]++; else r.push([1, v]); } return r; };
  const stts = runs(S.map((s) => s.dur)), cts = S.some((s) => s.cts) ? runs(S.map((s) => s.cts)) : null, syncs = S.map((s, i) => (s.sync ? i + 1 : 0)).filter(Boolean);
  const build = (dataStart: number, big: boolean) => {
    let o = dataStart;
    const offs = S.map((s) => { const v = o; o += s.size; return v; });
    const stblNew = box('stbl',
      raw(b, stsd),
      full('stts', 0, 0, u32(stts.length), ...stts.flatMap(([n, d]) => [u32(n), u32(d)])),
      ...(cts ? [full('ctts', S.some((s) => s.cts < 0) ? 1 : 0, 0, u32(cts.length), ...cts.flatMap(([n, d]) => [u32(n), u32(d)]))] : []),
      ...(syncs.length < S.length ? [full('stss', 0, 0, u32(syncs.length), ...syncs.map(u32))] : []),
      full('stsc', 0, 0, u32(1), u32(1), u32(1), u32(1)),
      full('stsz', 0, 0, u32(0), u32(S.length), ...S.map((s) => u32(s.size))),
      big ? full('co64', 0, 0, u32(S.length), ...offs.map(u64)) : full('stco', 0, 0, u32(S.length), ...offs.map(u32)),
    );
    const minfNew = box('minf', ...mi.filter((q) => q.type !== 'stbl').map((q) => raw(b, q)), stblNew);
    const mdiaNew = box('mdia', withDuration(b, mdhd, total), raw(b, hdlr), minfNew);
    const trakNew = box('trak', withDuration(b, tkhd, movieDur), mdiaNew);
    return box('moov', withDuration(b, mvhd, movieDur), trakNew);
  };
  const ftyp = box('ftyp', Buffer.from('isom', 'latin1'), u32(0x200), Buffer.from('isomiso2avc1mp41', 'latin1'));
  const dataLen = S.reduce((a, s) => a + s.size, 0), big = ftyp.length + dataLen + 64 * S.length + 4096 > 0xffffffff;
  let moovNew = build(0, big);
  moovNew = build(ftyp.length + moovNew.length + 8, big);
  const mdat = Buffer.concat([u32(dataLen + 8), Buffer.from('mdat', 'latin1'), ...S.map((s) => b.subarray(s.off, s.off + s.size))]);
  return { mp4: Buffer.concat([ftyp, moovNew, mdat]), seconds: total / timescale, samples: S.length };
}
