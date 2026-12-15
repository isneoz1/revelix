// Attaches debug information to a program: PDB, DWARF (internal, separate, dSYM), Go table, mini-symbols.
import { banner, kernelSymbols } from '../formats/linux.ts';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import type { Target } from '../core/session.ts';
import { loadProgram, type Program } from './program.ts';
import { VOID, type CType, type Field, type FuncType, type TypeDb } from './ctypes.ts';
import { Pdb, isPdb } from './pdb.ts';
import { applyLinkMap, isLinkMap, parseLinkMap } from './linkmap.ts';
import { Dwarf, type Die, type DwarfFunc } from './dwarf.ts';
import { applyGo, goInfo, type GoInfo } from './go.ts';
import { xz } from '../archive/codecs.ts';
import { parseElf } from '../formats/elf.ts';
import { plural } from '../util/cut.ts';

export interface DebugInfo { pdb?: Pdb; pdbPath?: string; dwarf?: Dwarf; dwarfPath?: string; go?: GoInfo; mini?: number; notes: string[] }
const MAX_FIELDS = 800;
/** The first `n` items of a type's list; beyond, the shortening is recorded in the type database. */
function keep<T>(db: TypeDb, name: string, l: T[], n: number, what: string): T[] { if (l.length > n) db.simplified.set(name, `${l.length} ${what}, the first ${n.toLocaleString('en-US')} kept`); return l.slice(0, n); }
const ident = (n: string) => { const s = n.replace(/[^\w]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 120) || 'anonymous'; return /^\d/.test(s) ? '_' + s : s; };
/** Removes overlapping fields (anonymous unions, bitfields): the engine requires it. */
function tidy(db: TypeDb, fields: Field[], size: number, name = '?'): Field[] { const out: Field[] = []; let end = 0; const names = new Set<string>(); for (const f of fields.sort((a, b) => a.off - b.off || db.size(b.type) - db.size(a.type))) { const n = db.size(f.type); if (n <= 0 || f.off < end || f.off + n > size) continue; let nm = ident(f.name || `field_${f.off.toString(16)}`); while (names.has(nm)) nm += '_'; names.add(nm); out.push({ name: nm, off: f.off, type: f.type }); end = f.off + n; if (out.length >= MAX_FIELDS) { db.simplified.set(name, `more than ${plural(MAX_FIELDS, 'field')}, the first ${MAX_FIELDS} kept`); break; } } return out; }

/** Types of a PDB converted for the decompiler. */
export class PdbTypes {
  readonly pdb: Pdb; readonly db: TypeDb; #memo = new Map<number, CType>();
  constructor(pdb: Pdb, db: TypeDb) { this.pdb = pdb; this.db = db; }
  #base(id: number): CType { const B = this.db.base, N: Record<number, string> = { 0x08: 'int', 0x10: 'char', 0x68: 'schar', 0x20: 'uchar', 0x69: 'uchar', 0x70: 'char', 0x7c: 'char', 0x71: 'wchar_t', 0x7a: 'char16_t', 0x7b: 'char32_t', 0x11: 'short', 0x72: 'short', 0x21: 'ushort', 0x73: 'ushort', 0x12: 'int', 0x74: 'int', 0x22: 'uint', 0x75: 'uint', 0x13: 'longlong', 0x76: 'longlong', 0x23: 'ulonglong', 0x77: 'ulonglong', 0x14: 'int128', 0x24: 'uint128', 0x40: 'float', 0x41: 'double', 0x42: 'float10', 0x46: 'half', 0x30: 'bool', 0x31: 'short', 0x32: 'int', 0x33: 'longlong' }; const t = N[id & 0xff] ? B.get(N[id & 0xff])! : VOID; return (id >> 8) & 15 ? { k: 'ptr', to: t } : t; }
  type(id: number, depth = 0): CType {
    if (id < 0x1000) return this.#base(id);
    const hit = this.#memo.get(id);
    if (hit) return hit;
    const raw = this.pdb.raw(id);
    if (!raw || depth > 24) return VOID;
    const set = (t: CType) => { this.#memo.set(id, t); return t; };
    switch (raw.k) {
      case 'mod': return set(this.type(raw.to, depth + 1));
      case 'ptr': { const inner = this.pdb.raw(raw.to); return set({ k: 'ptr', to: depth > 3 && inner && (inner.k === 'struct' || inner.k === 'ptr') ? VOID : this.type(raw.to, depth + 1) }); }
      case 'array': { const of = this.type(raw.of, depth + 1), n = this.db.size(of); return set(n > 0 ? { k: 'array', of, n: Math.max(1, Math.floor(raw.size / n)) } : { k: 'array', of: this.db.base.get('undefined')!, n: Math.max(1, raw.size) }); }
      case 'func': return set({ k: 'func', ret: this.type(raw.ret, depth + 1), params: raw.args.map((a, i) => ({ name: raw.names?.[i] ?? `p${i + 1}`, type: this.param(this.type(a, depth + 1)) })), variadic: raw.variadic });
      case 'enum': { const t: CType = { k: 'enum', name: ident(raw.name), size: raw.size || 4, signed: true, values: keep(this.db, ident(raw.name), raw.values, 2000, 'enum values').map(([n, v]) => [ident(n), BigInt(Math.trunc(v))]) }; return set(t); }
      case 'struct': {
        const full = raw.fwd ? this.pdb.find(raw.name) : undefined;
        if (full !== undefined && full !== id) return set(this.type(full, depth + 1));
        const s = this.db.struct(ident(raw.name), raw.union);
        set(s);
        if (s.complete || raw.fwd) return s;
        s.size = raw.size; s.align = 1; s.complete = true;
        if (raw.union) { const u = raw.members.map((m) => ({ name: ident(m.name), off: 0, type: this.type(m.type, depth + 1) })).filter((m) => this.db.size(m.type) > 0 && this.db.size(m.type) <= raw.size); s.fields = keep(this.db, s.name, u.filter((m, i) => u.findIndex((x) => x.name === m.name) === i), 60, 'union members'); } else s.fields = tidy(this.db, raw.members.filter((m) => !m.bit).map((m) => ({ name: m.name, off: m.off, type: this.type(m.type, depth + 1) })), raw.size, s.name);
        if (!s.fields.length && raw.size > 0) s.fields = [{ name: 'data', off: 0, type: { k: 'array', of: this.db.base.get('undefined')!, n: raw.size } }];
        return s;
      }
    }
  }
  /** Structures passed by value that exceed a register become pointers. */
  param(t: CType): CType { return t.k === 'array' ? { k: 'ptr', to: t.of } : t.k === 'struct' && ![1, 2, 4, 8].includes(this.db.size(t)) ? { k: 'ptr', to: t } : t.k === 'struct' ? this.db.base.get(({ 1: 'uchar', 2: 'ushort', 4: 'uint', 8: 'ulonglong' } as any)[this.db.size(t)])! : t.k === 'void' ? this.db.base.get('undefined8')! : t; }
  proto(id: number, names: string[]): FuncType | undefined { const raw = this.pdb.raw(id); if (!raw || raw.k !== 'func') return undefined; const ret = this.type(raw.ret, 1); if (ret.k === 'struct') return undefined; const args = raw.args.map((a, i) => ({ name: ident(names[i] || `p${i + 1}`), type: this.param(this.type(a, 1)) })); const seen = new Set<string>(); for (const a of args) { while (seen.has(a.name)) a.name += '_'; seen.add(a.name); } return { k: 'func', ret, params: args, variadic: raw.variadic }; }
}
/** DWARF types converted for the decompiler. */
export class DwarfTypes {
  readonly d: Dwarf; readonly db: TypeDb; #memo = new Map<number, CType>();
  constructor(d: Dwarf, db: TypeDb) { this.d = d; this.db = db; }
  #base(x: Die): CType {
    const B = this.db.base, u = [7, 8, 2].includes(x.enc), pick = (n: string) => B.get(n)!;
    if (x.enc === 4) return pick(x.size === 4 ? 'float' : x.size === 8 ? 'double' : x.size === 2 ? 'half' : x.size === 16 ? 'float16' : 'float10');
    if (x.enc === 2 && x.size === 1) return pick('bool');
    if ((x.enc === 6 || x.enc === 8) && x.size === 1) return pick(x.name === 'char' ? 'char' : u ? 'uchar' : 'schar');
    if (x.enc === 0x10) return pick(x.size === 2 ? 'char16_t' : x.size === 4 ? 'char32_t' : 'char');
    return pick(({ 1: u ? 'uchar' : 'schar', 2: u ? 'ushort' : 'short', 4: u ? 'uint' : 'int', 8: u ? 'ulonglong' : 'longlong', 16: u ? 'uint128' : 'int128' } as any)[x.size] ?? 'undefined');
  }
  type(off: number, depth = 0): CType {
    if (off < 0) return VOID;
    const hit = this.#memo.get(off);
    if (hit) return hit;
    const x = this.d.get(off);
    if (!x || depth > 24) return VOID;
    const set = (t: CType) => { this.#memo.set(off, t); return t; };
    const kids = () => x.kids.map((k) => this.d.get(k)!).filter(Boolean);
    switch (x.tag) {
      case 0x24: return set(this.#base(x));
      case 0x0f: case 0x10: case 0x42: { const t = this.d.get(x.type); return set({ k: 'ptr', to: depth > 3 && t && [0x13, 0x02, 0x17, 0x0f].includes(t.tag) ? VOID : this.type(x.type, depth + 1) }); }
      case 0x26: case 0x35: case 0x37: case 0x47: case 0x16: return set(this.type(x.type, depth + 1));
      case 0x01: { const of = this.type(x.type, depth + 1); let t = of; for (const k of kids().filter((q) => q.tag === 0x21).reverse()) t = { k: 'array', of: t, n: Math.max(1, k.upper) }; return set(t === of ? { k: 'array', of, n: 1 } : t); }
      case 0x15: return set({ k: 'func', ret: this.type(x.type, depth + 1), params: kids().filter((k) => k.tag === 0x05).map((k, i) => ({ name: ident(k.name || `p${i + 1}`), type: this.param(this.type(k.type, depth + 1)) })), variadic: false });
      case 0x04: return set({ k: 'enum', name: ident(x.name || `enum_${off.toString(16)}`), size: x.size > 0 ? x.size : 4, signed: true, values: keep(this.db, ident(x.name || `enum_${off.toString(16)}`), kids().filter((k) => k.tag === 0x28), 2000, 'enum values').map((k) => [ident(k.name), k.val ?? 0n]) });
      case 0x13: case 0x02: case 0x17: {
        const s = this.db.struct(ident(x.name ? this.d.qualified(x) : `struct_${off.toString(16)}`), x.tag === 0x17);
        set(s);
        if (s.complete || x.decl || x.size < 0) return s;
        s.size = x.size; s.align = 1; s.complete = true;
        const mem = kids().filter((k) => (k.tag === 0x0d || k.tag === 0x1c) && !k.bits && k.off2 >= 0 || (x.tag === 0x17 && k.tag === 0x0d)).map((k) => ({ name: k.name || 'base', off: Math.max(0, k.off2), type: this.type(k.type, depth + 1) }));
        s.fields = x.tag === 0x17 ? keep(this.db, s.name, mem.filter((m, i) => this.db.size(m.type) > 0 && mem.findIndex((q) => q.name === m.name) === i).map((m) => ({ ...m, off: 0, name: ident(m.name) })), 60, 'union members') : tidy(this.db, mem, x.size, s.name);
        if (!s.fields.length && x.size > 0) s.fields = [{ name: 'data', off: 0, type: { k: 'array', of: this.db.base.get('undefined')!, n: x.size } }];
        return s;
      }
      default: return VOID;
    }
  }
  param(t: CType): CType { return t.k === 'array' ? { k: 'ptr', to: t.of } : t.k === 'struct' ? ([1, 2, 4, 8].includes(this.db.size(t)) ? this.db.base.get(({ 1: 'uchar', 2: 'ushort', 4: 'uint', 8: 'ulonglong' } as any)[this.db.size(t)])! : { k: 'ptr', to: t }) : t.k === 'void' ? this.db.base.get('undefined8')! : t; }
  proto(f: DwarfFunc): FuncType | undefined {
    let x = this.d.get(f.die), ret = x?.type ?? -1;
    if (!x) return undefined;
    for (let s: Die | undefined = x, i = 0; s && ret < 0 && i < 4; i++) { s = s.spec >= 0 ? this.d.get(s.spec) : undefined; if (s) ret = s.type; }
    const ps = x.kids.map((k) => this.d.get(k)!).filter((k) => k && k.tag === 0x05).map((k) => { let n = k.name, t = k.type, s: Die | undefined = k; for (let i = 0; s && s.spec >= 0 && i < 4; i++) { s = this.d.get(s.spec); if (!s) break; n ||= s.name; if (t < 0) t = s.type; } return { n, t }; });
    if (ps.some((q) => q.t < 0)) return undefined;
    const r = this.type(ret, 1);
    if (r.k === 'struct') return undefined;
    const seen = new Set<string>(), params = ps.map((q, i) => { let name = ident(q.n || `p${i + 1}`); while (seen.has(name)) name += '_'; seen.add(name); return { name, type: this.param(this.type(q.t, 1)) }; });
    return { k: 'func', ret: r, params, variadic: false };
  }
}

/** Applies a PDB: names, bounds, prototypes. */
export function applyPdb(p: Program, pdb: Pdb): number {
  const base = p.imageBase, conv = new PdbTypes(pdb, p.types), by = new Map<number, (typeof pdb.funcs)[0]>();
  let n = 0;
  for (const f of pdb.funcs) { const a = base + f.rva; if (!p.isExec(a)) continue; p.addSym({ addr: a, name: f.name, kind: 'func', size: f.size, source: 'pdb' }); p.starts.push({ addr: a, end: f.size ? a + f.size : undefined, source: 'pdb' }); by.set(a, f); n++; }
  for (const f of pdb.publics) { const a = base + f.rva; if (!p.mapped(a)) continue; if (p.isExec(a) && f.func && !by.has(a)) p.starts.push({ addr: a, source: 'pdb' }); p.addSym({ addr: a, name: f.name, kind: p.isExec(a) ? 'func' : 'data', size: 0, source: 'pdb' }); n++; }
  for (const d of pdb.data) { const a = base + d.rva; if (!p.mapped(a) || p.isExec(a)) continue; p.addSym({ addr: a, name: d.name, kind: 'data', size: 0, source: 'pdb' }); if (d.type) p.dataType.set(a, () => { const t = conv.type(d.type, 1); return t.k === 'void' || t.k === 'func' ? undefined : t; }); }
  const prev = p.protoAt;
  p.protoAt = (a) => { const f = by.get(a); if (!f || !f.type) return prev?.(a); try { const names = (f.locals ?? []).filter((l) => l.where === 'parameter').map((l) => l.name); const raw = pdb.raw(f.type); if (raw?.k === 'func' && raw.self && names[0] !== 'this') names.unshift('this'); return conv.proto(f.type, names); } catch { return prev?.(a); } };
  return n;
}
/** Applies a DWARF: names, bounds, prototypes, global variables. */
export function applyDwarf(p: Program, d: Dwarf): number {
  d.scan();
  const conv = new DwarfTypes(d, p.types), by = new Map<number, DwarfFunc>();
  for (const f of d.funcs) { if (!p.isExec(f.addr)) continue; if (!by.has(f.addr)) by.set(f.addr, f); const name = f.linkage || f.name; if (name) p.addSym({ addr: f.addr, name, kind: 'func', size: f.end - f.addr, source: 'dwarf' }); p.starts.push({ addr: f.addr, end: f.end > f.addr ? f.end : undefined, source: 'dwarf' }); }
  for (const v of d.vars) { if (v.name) p.addSym({ addr: v.addr, name: v.name, kind: 'data', size: 0, source: 'dwarf' }); const x = d.get(v.die); let ty = x?.type ?? -1; if (ty < 0 && x && x.spec >= 0) ty = d.get(x.spec)?.type ?? -1; if (ty >= 0) p.dataType.set(v.addr, () => { const t = conv.type(ty, 1); return t.k === 'void' || t.k === 'func' ? undefined : t; }); }
  const prev = p.protoAt;
  p.protoAt = (a) => { const f = by.get(a); if (!f) return prev?.(a); try { return conv.proto(f) ?? prev?.(a); } catch { return prev?.(a); } };
  return by.size;
}
const near = (path: string) => { try { return statSync(path).isFile() && statSync(path).size < 2 ** 31 ? path : null; } catch { return null; } };
/** PDB that matches exactly (GUID and age) next to the binary. */
export function findPdb(t: Target): string | null {
  const cv = t.program.pe?.pdb;
  if (!cv || t.virtual) return null;
  const dir = dirname(t.path), names = [basename(cv.path.replace(/\\/g, '/')), basename(t.path).replace(/\.\w+$/, '') + '.pdb'];
  for (const c of [...names.map((n) => join(dir, n)), cv.path]) { if (!/^[A-Za-z]:|^\//.test(c) || !near(c)) continue; try { const b = readFileSync(c); if (!isPdb(b)) continue; const q = new Pdb(b); if (q.guid === cv.guid) return c; } catch { /* unreadable */ } }
  return null;
}
export function findDwarf(t: Target): string | null {
  if (t.virtual) return null;
  const p = t.program, dir = dirname(t.path), bn = basename(t.path), c: string[] = [];
  if (p.elf) {
    const id = p.elf.buildId, link = p.elf.debuglink?.file;
    if (link) c.push(join(dir, link), join(dir, '.debug', link), join('/usr/lib/debug', dir, link));
    c.push(join(dir, bn + '.debug'), join(dir, bn.replace(/\.\w+$/, '') + '.debug'));
    if (id) c.push(`/usr/lib/debug/.build-id/${id.slice(0, 2)}/${id.slice(2)}.debug`, join(dir, '.build-id', id.slice(0, 2), id.slice(2) + '.debug'), join(dir, id.slice(2) + '.debug'));
  } else if (p.macho) c.push(join(dir, bn + '.dSYM', 'Contents', 'Resources', 'DWARF', bn), join(dir, '..', bn + '.app.dSYM', 'Contents', 'Resources', 'DWARF', bn));
  for (const x of c) if (x !== t.path && near(x)) return x;
  return null;
}
/** Loads a separate debug file and applies it. */
export function loadDebug(t: Target, path: string, info: DebugInfo): string {
  const b = readFileSync(path), p = t.program;
  if (isPdb(b)) { const q = new Pdb(b), cv = p.pe?.pdb; const same = !cv || q.guid === cv.guid; info.pdb = q; info.pdbPath = path; const n = applyPdb(p, q); return `${n} PDB symbols${same ? '' : ' (warning: GUID different from that of the binary)'}`; }
  if (isLinkMap(b)) {
    const m = parseLinkMap(Buffer.from(b).toString('utf8')), r = applyLinkMap(p, m);
    if (!r.n) throw new Error(`${m.kind} map file without any symbol applicable to this target (${r.skipped} outside the image)`);
    return `${plural(r.n, 'symbol')} from the ${m.kind} map file ${basename(path)}${r.skipped ? ` (${r.skipped} outside the image)` : ''}`;
  }
  const o = loadProgram(b, p.macho ? { arch: p.macho.arch } : {}), d = Dwarf.open(o);
  if (o.elf && p.elf?.buildId && o.elf.buildId && o.elf.buildId !== p.elf.buildId) info.notes.push('Different build IDs: symbols possibly shifted.');
  let n = 0;
  for (const s of o.symsAt.values()) if ((s.kind === 'func' || s.kind === 'data' || s.kind === 'export') && p.mapped(s.addr)) { p.addSym({ ...s, source: 'debug' }); if (s.kind !== 'data' && p.isExec(s.addr)) p.starts.push({ addr: s.addr, end: s.size ? s.addr + s.size : undefined, source: 'debug' }); n++; }
  if (d) { info.dwarf = d; info.dwarfPath = path; n += applyDwarf(p, d); }
  return `${plural(n, 'symbol')} from ${basename(path)}`;
}
/** Automatic search before the analysis. */
export function autoDebug(t: Target, p: Program): DebugInfo {
  return t.slot('debug', () => {
    const info: DebugInfo = { notes: [] };
    if (process.env.OPSIS_NO_DEBUG) return info;
    const step = (what: string, f: () => void) => { try { f(); } catch (e: any) { info.notes.push(`${what}: ${e.message}`); } };
    step('Go', () => { const g = goInfo(p); if (g) { info.go = g; const n = applyGo(p, g); if (n) info.notes.push(`Go ${g.version}: ${n} named functions`); } });
    step('mini-symbols', () => { const s = p.elf?.sections.find((x) => x.name === '.gnu_debugdata'); if (!s) return; const raw = xz(Buffer.from(p.file.buffer, p.file.byteOffset + s.off, s.size)), e = parseElf(raw); let n = 0; for (const y of e.symbols) if (y.type === 2 && y.value && p.isExec(y.value)) { p.addSym({ addr: y.value, name: y.name, kind: 'func', size: y.size, source: 'symtab' }); p.starts.push({ addr: y.value, end: y.size ? y.value + y.size : undefined, source: 'symtab' }); n++; } info.mini = n; info.notes.push(`.gnu_debugdata: ${plural(n, 'function')}`); });
    step('DWARF', () => { const total = p.elf?.sections.filter((s) => /debug_info/.test(s.name)).reduce((n, s) => n + s.size, 0) ?? 0; if (total > 400e6) { info.notes.push('DWARF too large for automatic loading (dwarf tool).'); return; } const d = Dwarf.open(p); if (d) { info.dwarf = d; info.dwarfPath = t.path; const n = applyDwarf(p, d); info.notes.push(`DWARF: ${plural(n, 'function')}`); } });
    step('Linux kernel', () => { const e = p.elf; if (!e || e.symbols.length > 1000) return; const b = Buffer.from(p.file.buffer, p.file.byteOffset, p.file.length); if (!banner(b)) return; const s = kernelSymbols({ kind: 'vmlinux', arch: e.machineName, image: b, form: 'ELF (vmlinux)', notes: [] }); if (!s) return; let n = 0; for (const y of s.syms) { const a = p.toOff(s.base + BigInt(y.off)), fn = /[tTwW]/.test(y.type) && p.isExec(a); if (!y.name || a < 0 || !p.mapped(a)) continue; p.addSym({ addr: a, name: y.name, kind: fn ? 'func' : 'data', size: 0, source: 'symtab' }); if (fn) p.starts.push({ addr: a, source: 'symbol' }); n++; } info.notes.push(`Linux kernel: ${plural(n, 'name')} from its own tables (${s.layout})`); });
    step('PDB', () => { const f = findPdb(t); if (f) info.notes.push(loadDebug(t, f, info)); });
    step('separate symbols', () => { if (info.dwarf) return; const f = findDwarf(t); if (f) info.notes.push(loadDebug(t, f, info)); });
    return info;
  });
}
export { existsSync };
