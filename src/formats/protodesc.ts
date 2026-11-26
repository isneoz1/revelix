// Descripteurs protobuf (FileDescriptorProto) enfouis dans un binaire → fichiers .proto.
import { Bin } from '../util/bin.ts';

interface Raw { f: number; w: number; v: bigint; b: Buffer }
function fields(b: Buffer): Raw[] | null {
  const out: Raw[] = [], r = new Bin(b);
  let o = 0;
  const vi = (): bigint | null => { let v = 0n, s = 0n; for (let i = 0; i < 10; i++) { if (o >= b.length) return null; const c = b[o++]; v |= BigInt(c & 0x7f) << s; if (c < 0x80) return v; s += 7n; } return null; };
  while (o < b.length) {
    const k = vi();
    if (k === null) return null;
    const f = Number(k >> 3n), w = Number(k & 7n);
    if (!f || f > 536870911) return null;
    if (w === 0) { const v = vi(); if (v === null) return null; out.push({ f, w, v, b: Buffer.alloc(0) }); }
    else if (w === 2) { const n = vi(); if (n === null || o + Number(n) > b.length) return null; out.push({ f, w, v: 0n, b: b.subarray(o, o + Number(n)) }); o += Number(n); }
    else if (w === 5) { if (o + 4 > b.length) return null; out.push({ f, w, v: BigInt(r.u32(o)), b: b.subarray(o, o + 4) }); o += 4; }
    else if (w === 1) { if (o + 8 > b.length) return null; out.push({ f, w, v: r.u64(o), b: b.subarray(o, o + 8) }); o += 8; }
    else return null;
  }
  return out;
}
export interface ProtoFile { name: string; pkg: string; deps: string[]; syntax: string; messages: Msg[]; enums: En[]; services: Svc[]; extensions: Fld[]; options: string[] }
interface Fld { name: string; num: number; label: number; type: number; tname: string; def: string; oneof: number; json: string; p3opt: boolean; packed?: boolean; extendee: string; deprecated: boolean }
interface Msg { name: string; fields: Fld[]; nested: Msg[]; enums: En[]; oneofs: string[]; mapEntry: boolean; ranges: [number, number][]; ext: Fld[] }
interface En { name: string; values: [string, number][] }
interface Svc { name: string; methods: { name: string; in: string; out: string; cs: boolean; ss: boolean }[] }
const S = (l: Raw[], f: number) => l.find((x) => x.f === f && x.w === 2)?.b.toString('utf8') ?? '', N = (l: Raw[], f: number) => Number(BigInt.asIntN(64, l.find((x) => x.f === f && x.w === 0)?.v ?? 0n)), M = (l: Raw[], f: number) => l.filter((x) => x.f === f && x.w === 2).map((x) => x.b);
const bad = (): never => { throw new Error('descripteur incohérent'); };
function fld(b: Buffer): Fld { const l = fields(b) ?? bad(), o = M(l, 8)[0], ol = o ? fields(o) ?? [] : []; const name = S(l, 1); if (!/^[A-Za-z_]\w*$/.test(name)) bad(); const pk = ol.find((x) => x.f === 2 && x.w === 0); return { name, num: N(l, 3), label: N(l, 4), type: N(l, 5), tname: S(l, 6), def: S(l, 7), oneof: l.some((x) => x.f === 9) ? N(l, 9) : -1, json: S(l, 10), p3opt: !!N(l, 17), packed: pk ? !!pk.v : undefined, extendee: S(l, 2), deprecated: !!N(ol, 3) }; }
function en(b: Buffer): En { const l = fields(b) ?? bad(); return { name: S(l, 1), values: M(l, 2).map((v) => { const q = fields(v) ?? bad(); return [S(q, 1), N(q, 2) | 0]; }) }; }
function msg(b: Buffer, depth = 0): Msg { const l = fields(b) ?? bad(); if (depth > 30) bad(); const opt = M(l, 7)[0]; return { name: S(l, 1), fields: M(l, 2).map(fld), nested: M(l, 3).map((x) => msg(x, depth + 1)), enums: M(l, 4).map(en), ext: M(l, 6).map(fld), oneofs: M(l, 8).map((x) => S(fields(x) ?? bad(), 1)), mapEntry: opt ? !!N(fields(opt) ?? [], 7) : false, ranges: M(l, 9).map((x) => { const q = fields(x) ?? bad(); return [N(q, 1), N(q, 2)]; }) }; }
export function parseDescriptor(b: Buffer): ProtoFile | null {
  try {
    const l = fields(b);
    if (!l) return null;
    const name = S(l, 1);
    if (!/^[\w./-]+\.proto$/.test(name) || !l.every((x) => x.f <= 14 || x.f === 15)) return null;
    const opt = M(l, 8)[0], ol = opt ? fields(opt) ?? [] : [], options: string[] = [];
    if (S(ol, 1)) options.push(`option java_package = ${JSON.stringify(S(ol, 1))};`);
    if (S(ol, 8)) options.push(`option java_outer_classname = ${JSON.stringify(S(ol, 8))};`);
    if (S(ol, 11)) options.push(`option go_package = ${JSON.stringify(S(ol, 11))};`);
    if (S(ol, 36)) options.push(`option objc_class_prefix = ${JSON.stringify(S(ol, 36))};`);
    if (S(ol, 37)) options.push(`option csharp_namespace = ${JSON.stringify(S(ol, 37))};`);
    return { name, pkg: S(l, 2), deps: M(l, 3).map((x) => x.toString('utf8')), messages: M(l, 4).map((x) => msg(x)), enums: M(l, 5).map(en), services: M(l, 6).map((x) => { const q = fields(x) ?? bad(); return { name: S(q, 1), methods: M(q, 2).map((m) => { const z = fields(m) ?? bad(); return { name: S(z, 1), in: S(z, 2), out: S(z, 3), cs: !!N(z, 5), ss: !!N(z, 6) }; }) }; }), extensions: M(l, 7).map(fld), syntax: S(l, 12) || 'proto2', options };
  } catch { return null; }
}
/** Plus long préfixe valide commençant par le champ « name ». */
function carve(d: Buffer, at: number): ProtoFile | null {
  let o = at, best = -1, n = 0;
  const vi = (): number => { let v = 0, s = 1; for (let i = 0; i < 6; i++) { if (o >= d.length) return -1; const c = d[o++]; v += (c & 0x7f) * s; if (c < 0x80) return v; s *= 128; } return -1; };
  let last = 0;
  while (o < d.length && n++ < 5000) {
    const k = vi(), f = k >> 3, w = k & 7;
    if (k < 0 || ![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14].includes(f)) break;
    if (f === 1 && n > 1) break;
    if (f < last && !(f >= 3 && f <= 12)) break;
    if (w === 2) { const l = vi(); if (l < 0 || o + l > d.length) break; if ((f === 4 || f === 5 || f === 6 || f === 7 || f === 8) && fields(d.subarray(o, o + l)) === null) break; if (f === 3 && !/^[\w./-]+\.proto$/.test(d.toString('utf8', o, o + l))) break; o += l; } else if (w === 0 && (f === 10 || f === 11 || f === 14)) { if (vi() < 0) break; } else break;
    last = f;
    best = o;
  }
  return best > at + 8 ? parseDescriptor(d.subarray(at, best)) : null;
}
export function descriptors(chunks: Buffer[], gunzip: (b: Buffer) => Buffer | null): ProtoFile[] {
  const out = new Map<string, ProtoFile>(), weigh = (f: ProtoFile) => f.messages.length * 10 + f.enums.length + f.services.length * 5 + f.deps.length;
  const put = (f: ProtoFile | null) => { if (f && (!out.has(f.name) || weigh(out.get(f.name)!) < weigh(f))) out.set(f.name, f); };
  for (const d of chunks) {
    for (let i = d.indexOf('.proto'); i >= 0; i = d.indexOf('.proto', i + 6)) {
      const end = i + 6;
      for (let len = 7; len < 250; len++) { const s = end - len; if (s < 2) break; const c = d[s]; if (!(c === 0x2e || c === 0x2f || c === 0x5f || c === 0x2d || (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a))) break; if (len < 128 ? d[s - 1] === len && d[s - 2] === 0x0a : d[s - 2] === ((len & 0x7f) | 0x80) && d[s - 1] === len >> 7 && d[s - 3] === 0x0a) { put(carve(d, len < 128 ? s - 2 : s - 3)); break; } }
    }
    // Go (anciens générateurs) : descripteur compressé en gzip
    let n = 0;
    for (let i = d.indexOf(Buffer.from([0x1f, 0x8b, 0x08])); i >= 0 && n < 3000; i = d.indexOf(Buffer.from([0x1f, 0x8b, 0x08]), i + 1), n++) { const z = gunzip(d.subarray(i, i + (1 << 20))); if (z && z[0] === 0x0a) put(parseDescriptor(z)); }
  }
  return [...out.values()].sort((a, b) => a.name.localeCompare(b.name));
}
const TY = ['', 'double', 'float', 'int64', 'uint64', 'int32', 'fixed64', 'fixed32', 'bool', 'string', 'group', 'message', 'bytes', 'uint32', 'enum', 'sfixed32', 'sfixed64', 'sint32', 'sint64'];
export function protoSource(f: ProtoFile): string {
  const p3 = f.syntax === 'proto3', short = (n: string) => (f.pkg && n.startsWith(`.${f.pkg}.`) ? n.slice(f.pkg.length + 2) : n.replace(/^\./, ''));
  const type = (x: Fld) => (x.type === 11 || x.type === 14 || x.type === 10 ? short(x.tname) : TY[x.type] ?? `type${x.type}`);
  const opts = (x: Fld) => { const o: string[] = []; if (x.def) o.push(`default = ${x.type === 9 ? JSON.stringify(x.def) : x.def}`); if (x.packed !== undefined && !(p3 && x.packed)) o.push(`packed = ${x.packed}`); if (x.deprecated) o.push('deprecated = true'); return o.length ? ` [${o.join(', ')}]` : ''; };
  const one = (x: Fld, m: Msg | null, ind: string, inOneof = false): string => { const e = m?.nested.find((q) => q.mapEntry && x.tname.endsWith('.' + q.name)); if (e && x.label === 3) { const k = e.fields.find((q) => q.num === 1), v = e.fields.find((q) => q.num === 2); return `${ind}map<${k ? type(k) : '?'}, ${v ? type(v) : '?'}> ${x.name} = ${x.num};`; } const lb = inOneof ? '' : x.label === 3 ? 'repeated ' : x.label === 2 ? 'required ' : p3 ? (x.p3opt ? 'optional ' : '') : 'optional '; return `${ind}${lb}${type(x)} ${x.name} = ${x.num}${opts(x)};`; };
  const enumText = (e: En, ind: string) => `${ind}enum ${e.name} {\n${e.values.some((v, i) => e.values.findIndex((q) => q[1] === v[1]) !== i) ? `${ind}  option allow_alias = true;\n` : ''}${e.values.map(([n, v]) => `${ind}  ${n} = ${v};`).join('\n')}\n${ind}}`;
  const msgText = (m: Msg, ind: string): string => {
    const body: string[] = [], done = new Set<Fld>();
    for (const e of m.enums) body.push(enumText(e, ind + '  '));
    for (const n of m.nested) if (!n.mapEntry) body.push(msgText(n, ind + '  '));
    for (const x of m.fields) { if (done.has(x)) continue; if (x.oneof >= 0 && !x.p3opt) { const l = m.fields.filter((q) => q.oneof === x.oneof && !q.p3opt); l.forEach((q) => done.add(q)); body.push(`${ind}  oneof ${m.oneofs[x.oneof] ?? 'choix'} {\n${l.map((q) => one(q, m, ind + '    ', true)).join('\n')}\n${ind}  }`); } else body.push(one(x, m, ind + '  ')); }
    for (const [a, b] of m.ranges) body.push(`${ind}  reserved ${a}${b - 1 > a ? ` to ${b - 1}` : ''};`);
    return `${ind}message ${m.name} {${body.length ? '\n' + body.join('\n') + '\n' + ind : ''}}`;
  };
  const ext = new Map<string, Fld[]>();
  for (const e of f.extensions) ext.set(e.extendee, [...(ext.get(e.extendee) ?? []), e]);
  return [`syntax = "${f.syntax === 'editions' ? 'proto3' : f.syntax}";`, f.pkg ? `\npackage ${f.pkg};` : '', f.deps.length ? '\n' + f.deps.map((d) => `import "${d}";`).join('\n') : '', f.options.length ? '\n' + f.options.join('\n') : '', ...f.enums.map((e) => '\n' + enumText(e, '')), ...f.messages.map((m) => '\n' + msgText(m, '')), ...[...ext].map(([k, l]) => `\nextend ${short(k)} {\n${l.map((x) => one(x, null, '  ')).join('\n')}\n}`), ...f.services.map((s) => `\nservice ${s.name} {\n${s.methods.map((m) => `  rpc ${m.name} (${m.cs ? 'stream ' : ''}${short(m.in)}) returns (${m.ss ? 'stream ' : ''}${short(m.out)});`).join('\n')}\n}`)].filter(Boolean).join('\n') + '\n';
}
