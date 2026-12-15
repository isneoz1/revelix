// Classes recovered from a binary: C++ RTTI (MSVC, Itanium), Swift metadata, Objective-C.
import type { Program } from './program.ts';
import { demangle } from './demangle.ts';

export interface CppClass { name: string; typeinfo: number; bases: { name: string; offset: number; virtual: boolean }[]; vtables: { addr: number; offset: number; methods: number[] }[]; abi: 'msvc' | 'itanium' }
export interface SwiftType { name: string; kind: string; addr: number; parent: string; fields: { name: string; type: string; mutable: boolean }[]; superclass: string; conforms: string[]; access: number }

/** Data pointers: target → locations. */
function reverse(p: Program): Map<number, number[]> {
  const m = new Map<number, number[]>(), put = (t: number, a: number) => { const l = m.get(t); if (l) l.push(a); else m.set(t, [a]); };
  if (p.ptrs.size) for (const [a, t] of p.ptrs) put(t, a);
  else for (const s of p.segs) { if (s.x || s.name === 'HEADER') continue; const n = s.data.length - p.psize; for (let o = 0; o <= n; o += p.psize) { const t = p.ptr(s.start + o); if (t > 0xfff && p.mapped(t)) put(t, s.start + o); } }
  return m;
}
const vtable = (p: Program, a: number, stop: Set<number>): number[] => { const out: number[] = []; for (let i = 0; i < 2000; i++) { const x = a + i * p.psize; if (i && stop.has(x)) break; const t = p.ptr(x), im = p.importAt.get(x); if (im) { out.push(x); continue; } const c = p.arch.cpu === 'arm' ? t - (t % 2) : t; if (!p.isExec(c)) { if (t === 0 && i && p.isExec(p.ptr(x + p.psize)) && out.length) { out.push(0); continue; } break; } out.push(c); } while (out.length && out[out.length - 1] === 0) out.pop(); return out; };

/** “.?AVbad_alloc@std@@” → “std::bad_alloc”. */
export function tdName(n: string): string { const d = demangle(`??_R0${n.slice(1)}@8`) ?? ''; const i = d.indexOf('('), m = i >= 0 && d.endsWith(')') ? d.slice(i + 1, -1).replace(/^(?:class |struct |union |enum )/, '') : undefined; return (m !== undefined ? m : d.replace(/(?<!\s)\s*`RTTI Type Descriptor'\s*/, '').replace(/^(class|struct|union|enum) /, '')) || n; }
export function msvcClasses(p: Program): CppClass[] {
  const ps = p.psize, base = p.imageBase, x64 = ps === 8, td = new Map<number, string>();
  for (const s of p.segs) {
    if (s.x) continue;
    const d = Buffer.from(s.data.buffer, s.data.byteOffset, s.data.length);
    for (let i = d.indexOf('.?A', 0, 'latin1'); i >= 0; i = d.indexOf('.?A', i + 3, 'latin1')) { const c = String.fromCharCode(d[i + 3]); if (!'VUTW'.includes(c)) continue; const e = d.indexOf(0, i), n = d.toString('latin1', i, e < 0 ? i + 4 : e), a = s.start + i - ps * 2; if (n.length > 2000 || !p.mapped(a)) continue; td.set(a, tdName(n)); }
  }
  if (!td.size) return [];
  const rev = reverse(p), cols: { col: number; td: number; off: number; chd: number }[] = [], R = (a: number) => base + (p.num(a, 4) >>> 0);
  if (x64) { for (const s of p.segs) { if (s.x || s.w && !/data/.test(s.name)) continue; for (let o = 0; o + 24 <= s.data.length; o += 4) { const a = s.start + o; if (p.num(a, 4) !== 1) continue; if (R(a + 20) !== a || !td.has(R(a + 12))) continue; cols.push({ col: a, td: R(a + 12), off: p.num(a + 4, 4), chd: R(a + 16) }); } } }
  else for (const t of td.keys()) for (const a of rev.get(t) ?? []) { const c = a - 12; if (p.num(c, 4) === 0 && p.mapped(p.ptr(c + 16)) && p.num(p.ptr(c + 16), 4) === 0) cols.push({ col: c, td: t, off: p.num(c + 4, 4), chd: p.ptr(c + 16) }); }
  const starts = new Set<number>(), byTd = new Map<number, CppClass>(), vt: [number, (typeof cols)[0]][] = [];
  for (const c of cols) for (const a of rev.get(c.col) ?? []) { starts.add(a); vt.push([a + ps, c]); }
  const cls = (t: number, chd?: number): CppClass => { let k = byTd.get(t); if (!k) { k = { name: td.get(t)!, typeinfo: t, bases: [], vtables: [], abi: 'msvc' }; byTd.set(t, k); if (chd !== undefined && p.mapped(chd)) { const n = p.num(chd + 8, 4), arr = x64 ? R(chd + 12) : p.ptr(chd + 12); for (let i = 1, skip = 0; i < Math.min(n, 200); i++) { const b = x64 ? R(arr + i * 4) : p.ptr(arr + i * 4); if (!p.mapped(b)) break; if (skip > 0) { skip--; continue; } const bt = x64 ? R(b) : p.ptr(b); skip = p.num(b + 4, 4); if (td.has(bt)) k.bases.push({ name: td.get(bt)!, offset: p.i32(b + 8), virtual: p.i32(b + 12) !== -1 }); } } } return k; };
  for (const c of cols) cls(c.td, c.chd);
  for (const [a, c] of vt) { const m = vtable(p, a, starts); if (m.length) cls(c.td, c.chd).vtables.push({ addr: a, offset: c.off, methods: m }); }
  for (const t of td.keys()) cls(t);
  return [...byTd.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export function itaniumClasses(p: Program): CppClass[] {
  const ps = p.psize, kind = new Map<number, 'class' | 'si' | 'vmi'>(), K = (n: string) => (/17__class_type_infoE/.test(n) ? 'class' : /20__si_class_type_infoE/.test(n) ? 'si' : /21__vmi_class_type_infoE/.test(n) ? 'vmi' : null);
  for (const r of p.elf?.relocs ?? []) { const k = K(r.symName ?? ''); if (k) kind.set(r.off, k as any); }
  for (const m of p.imports) { const k = K(m.name); if (k && m.addr) kind.set(m.addr, k as any); }
  for (const b of p.macho?.binds ?? []) { const k = K((b as any).name ?? ''); if (k) kind.set((b as any).addr, k as any); }
  const rev = reverse(p);
  // Statically linked C++ library: start from the names of the three internal types
  for (const [nm, k] of [['N10__cxxabiv117__class_type_infoE', 'class'], ['N10__cxxabiv120__si_class_type_infoE', 'si'], ['N10__cxxabiv121__vmi_class_type_infoE', 'vmi']] as const) {
    let vts: number[] = [];
    for (const n of [`_ZTV${nm}`, `__ZTV${nm}`]) { const a = p.byName.get(n); if (a) vts.push(a + ps * 2); }
    for (const s of p.segs) { if (s.x) continue; const d = Buffer.from(s.data.buffer, s.data.byteOffset, s.data.length), i = d.indexOf(nm + '\0', 0, 'latin1'); if (i < 0) continue; for (const a of rev.get(s.start + i) ?? []) for (const v of rev.get(a - ps) ?? []) if (p.num(v - ps, ps) === 0) vts.push(v + ps); }
    vts = [...new Set(vts)];
    for (const v of vts) for (const a of rev.get(v) ?? []) if (!kind.has(a)) kind.set(a, k);
  }
  if (!kind.size) return [];
  const name = (ti: number): string => { const a = p.ptr(ti + ps), raw = a > 0 ? p.cstr(a, 1024) : ''; if (!raw) { const s = p.symsAt.get(ti); return s ? (demangle(s.name) ?? s.name).replace(/^typeinfo for /, '') : `type_${p.va(ti).toString(16)}`; } return (demangle(`_ZTS${raw.replace(/^\*/, '')}`) ?? raw).replace(/^typeinfo name for /, ''); };
  const extName = (slot: number): string => { const t = p.ptr(slot); if (kind.has(t)) return name(t); const im = p.importAt.get(slot); if (im) return (demangle(im.name) ?? im.name).replace(/^typeinfo for /, ''); const b = (p.macho?.binds ?? []).find((x: any) => x.addr === slot) as any; if (b) return (demangle(b.name) ?? b.name).replace(/^typeinfo for /, ''); const r = p.elf?.relocs.find((x) => x.off === slot && x.symName); if (r) return (demangle(r.symName) ?? r.symName).replace(/^typeinfo for /, ''); return t > 0 ? name(t) : '?'; };
  const out: CppClass[] = [], starts = new Set<number>(), tiPtr = new Set<number>(kind.keys());
  for (const t of tiPtr) for (const a of rev.get(t) ?? []) starts.add(a - ps);
  for (const [ti, k] of kind) {
    const nm = name(ti);
    if (!nm || /^type_/.test(nm) && !p.mapped(p.ptr(ti + ps))) continue;
    const c: CppClass = { name: nm, typeinfo: ti, bases: [], vtables: [], abi: 'itanium' };
    if (k === 'si') c.bases.push({ name: extName(ti + ps * 2), offset: 0, virtual: false });
    else if (k === 'vmi') { const n = p.num(ti + ps * 2 + 4, 4); for (let i = 0; i < Math.min(n, 60); i++) { const q = ti + ps * 2 + 8 + i * ps * 2, fl = p.arch.bits === 64 ? Number(BigInt.asIntN(64, p.big(q + ps, 8))) : p.i32(q + ps); c.bases.push({ name: extName(q), offset: Math.floor(fl / 256), virtual: !!(fl & 1) }); } }
    for (const a of rev.get(ti) ?? []) { const top = p.arch.bits === 64 ? Number(BigInt.asIntN(64, p.big(a - ps, 8))) : p.i32(a - ps); if (top > 0 || top < -0x100000 || tiPtr.has(a - ps * 2) || p.ptrs.has(a - ps)) continue; const m = vtable(p, a + ps, starts); if (m.length) c.vtables.push({ addr: a + ps, offset: -top, methods: m }); }
    out.push(c);
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

/** Swift 5 metadata (ELF and Mach-O). */
export function swiftTypes(p: Program): { types: SwiftType[]; protocols: string[] } {
  const sect = (re: RegExp): { a: number; n: number } | null => { const s = p.macho?.sections.find((x) => re.test(x.name)) ?? p.elf?.sections.find((x) => re.test(x.name)); return s && s.size ? { a: s.addr, n: s.size } : null; };
  const rel = (a: number): number => { const v = p.i32(a); return v ? a + v : 0; };
  // Indirect relative reference: bit 0 = pointer to dereference
  const reli = (a: number): number => { const v = p.i32(a); if (!v) return 0; const t = a + (v & ~1); return v & 1 ? p.ptr(t) : t; };
  const ctxName = (a: number, depth = 0): string => {
    if (!a || !p.mapped(a) || depth > 12) return '';
    const k = p.num(a, 4) & 31;
    if (k === 2) return ctxName(reli(a + 4), depth + 1);
    if (k === 1) return ctxName(reli(a + 4), depth + 1);
    const par = k === 0 ? '' : ctxName(reli(a + 4), depth + 1), n = p.cstr(rel(a + 8), 400);
    return par ? `${par}.${n}` : n;
  };
  const type = (a: number): string => {
    if (!a || !p.mapped(a)) return '';
    const b = p.read(a, 300);
    if (!b) return '';
    let s = '', sym = '';
    for (let i = 0; i < b.length && b[i];) { if (b[i] >= 1 && b[i] <= 0x17) { const t = a + i + 1 + p.i32(a + i + 1); const c = b[i] === 1 ? t : b[i] === 2 ? p.ptr(t) : 0; sym = c ? ctxName(c) : ''; s += `\u0001${sym || (b[i] === 2 ? p.importAt.get(t)?.name ?? '?' : '?')}\u0002`; i += 5; } else if (b[i] >= 0x18 && b[i] <= 0x1f) { s += '?'; i += 1 + p.psize; } else s += String.fromCharCode(b[i++]); }
    const only = s.match(/^\u0001([^\u0002]*)\u0002$/);
    if (only) return only[1];
    const d = demangle('$s' + s.replace(/\u0001[^\u0002]*\u0002/g, (m) => { const q = m.slice(1, -1).split('.').pop() ?? '?'; return `${q.length}${q}V`; }) + 'D');
    const opt = s.match(/^\u0001([^\u0002]*)\u0002Sg$/);
    if (opt) return opt[1] + '?';
    const arr = s.match(/^Say\u0001([^\u0002]*)\u0002G$/);
    if (arr) return `[${arr[1]}]`;
    const S: Record<string, string> = { SS: 'String', Si: 'Int', Su: 'UInt', Sb: 'Bool', Sd: 'Double', Sf: 'Float', SSSg: 'String?', SiSg: 'Int?', SbSg: 'Bool?', SdSg: 'Double?', SaySSG: '[String]', yyc: '() -> ()', yXl: 'AnyObject', ypSg: 'Any?', yp: 'Any', s5Int32V: 'Int32', s6UInt32V: 'UInt32', s5Int64V: 'Int64', s6UInt64V: 'UInt64', s5UInt8V: 'UInt8', SDySSypG: '[String: Any]', SDyS2SG: '[String: String]' };
    return S[s] ?? d?.replace(/^\$s/, '') ?? s.replace(/[\u0001\u0002]/g, '');
  };
  const out: SwiftType[] = [], byAddr = new Map<number, SwiftType>(), t = sect(/^__swift5_types$|^swift5_type_metadata$/);
  if (t) for (let o = 0; o + 4 <= t.n; o += 4) {
    const a = reli(t.a + o);
    if (!a || !p.mapped(a)) continue;
    const fl = p.num(a, 4), k = fl & 31;
    if (k < 16 || k > 18) continue;
    const s: SwiftType = { name: ctxName(a), kind: k === 16 ? 'class' : k === 17 ? 'struct' : 'enum', addr: a, parent: ctxName(reli(a + 4)), fields: [], superclass: '', conforms: [], access: rel(a + 12) };
    const fd = rel(a + 16);
    if (fd && p.mapped(fd)) { s.superclass = k === 16 ? type(rel(fd + 4)) : ''; const n = p.num(fd + 12, 4), rs = p.num(fd + 10, 2); if (rs >= 12 && rs < 64 && n < 5000) for (let i = 0; i < n; i++) { const q = fd + 16 + i * rs; s.fields.push({ name: p.cstr(rel(q + 8), 300), type: type(rel(q + 4)), mutable: !!(p.num(q, 4) & 2) }); } }
    out.push(s); byAddr.set(a, s);
  }
  const c = sect(/^__swift5_proto$|^swift5_protocol_conformances$/);
  if (c) for (let o = 0; o + 4 <= c.n; o += 4) { const a = rel(c.a + o); if (!a || !p.mapped(a)) continue; const proto = reli(a), pn = ctxName(proto) || (() => { const v = p.i32(a); const im = v & 1 ? p.importAt.get(a + (v & ~1)) : undefined; return im ? demangle(im.name)?.replace(/^protocol descriptor for /, '') ?? im.name : ''; })(), tk = (p.num(a + 12, 4) >> 3) & 7, ty = tk === 0 ? rel(a + 4) : tk === 1 ? p.ptr(rel(a + 4)) : 0; const s = byAddr.get(ty); if (s && pn) s.conforms.push(pn); }
  const pr = sect(/^__swift5_protos$|^swift5_protocols$/), protocols: string[] = [];
  if (pr) for (let o = 0; o + 4 <= pr.n; o += 4) { const a = reli(pr.a + o); if (a && p.mapped(a)) protocols.push(ctxName(a)); }
  return { types: out.sort((x, y) => x.name.localeCompare(y.name)), protocols: protocols.filter(Boolean).sort() };
}
export const swiftText = (s: SwiftType): string => `${s.kind} ${s.name}${s.superclass || s.conforms.length ? ` : ${[s.superclass, ...s.conforms].filter(Boolean).join(', ')}` : ''} {\n${s.fields.map((f) => (s.kind === 'enum' ? `    case ${f.name}${f.type ? `(${f.type})` : ''}` : `    ${f.mutable ? 'var' : 'let'} ${f.name}: ${f.type || '?'}`)).join('\n')}\n}`;
