// Session: open targets, on-demand analyses, annotations, execution policy.
import { readFileSync, statSync, fstatSync, existsSync, writeFileSync, openSync, closeSync } from 'node:fs';
import { basename, join, resolve, isAbsolute, sep } from 'node:path';
import { totalmem } from 'node:os';
import { Db } from './db.ts';
import { InputError, NotNative } from './schema.ts';
import { inside, openCarrier, peel } from '../archive/contents.ts';
import { sha256 as hashSha256, sha1, md5 } from '../util/bin.ts';
import { identify, type Ident } from '../formats/identify.ts';
import { loadProgram, isNative, Program } from '../native/program.ts';
import { Analysis, type Func } from '../native/analyze.ts';
import { Decompiler, type FuncNotes } from '../native/decompile.ts';
import { StringIndex } from '../native/strings.ts';
import { attachApis } from '../native/apidb.ts';
import { settleCopies, withStartup } from '../dynamic/startup.ts';
import { Apk } from '../mobile/apk.ts';
import { plural } from '../util/cut.ts';

/** JNI prototypes already computed, per parent APK. */
const APK_PROTOS = new Map<string, Map<string, string>>();
import { dataDir } from '../util/paths.ts';
import { splitLines } from '../util/scan.ts';

/**
 * What s.replace(/<.*>/g, '').replace(/\(.*$/, '') gives, in linear time: on each line, from its first "<" to the last
 * ">" after it; then, on the last line, from its first "(" on.
 */
export function bareName(s: string): string {
  const l = splitLines(s);
  for (let i = 0; i < l.length; i += 2) { const a = l[i].indexOf('<'), b = l[i].lastIndexOf('>'); if (a >= 0 && b > a) l[i] = l[i].slice(0, a) + l[i].slice(b + 1); }
  const k = l.length - 1, c = l[k].indexOf('(');
  if (c >= 0) l[k] = l[k].slice(0, c);
  return l.join('');
}

export type Permission = 'exec' | 'network' | 'device' | 'write';
export interface Policy { exec: boolean; network: boolean; device: boolean; write: boolean; roots: string[] }
const policyFile = () => join(dataDir(), 'policy.json');
export function readPolicy(): Policy {
  const d: Policy = { exec: false, network: false, device: false, write: true, roots: [] };
  try { Object.assign(d, JSON.parse(readFileSync(policyFile(), 'utf8'))); } catch { /* default values */ }
  for (const k of ['exec', 'network', 'device', 'write'] as const) { const e = process.env[`OPSIS_ALLOW_${k.toUpperCase()}`]; if (e !== undefined) d[k] = /^(1|true|yes|on)$/i.test(e); }
  return d;
}
export function writePolicy(p: Policy) { writeFileSync(policyFile(), JSON.stringify(p, null, 2)); }
export class PolicyError extends Error {
  perm: Permission;
  constructor(perm: Permission, what: string) {
    const D: Record<Permission, string> = { exec: 'run a program', network: 'access the network', device: 'act on a device', write: 'write files' };
    super(`Action blocked by the security policy: ${what} needs permission to ${D[perm]}. The user can grant it with “opsis policy allow ${perm}” (or OPSIS_ALLOW_${perm.toUpperCase()}=1).`);
    this.perm = perm;
  }
}

export interface LoadOpts { lang?: string; base?: number; entry?: number; arch?: string; compiler?: string; context?: Record<string, number> }
/** Content of a file, or nothing if it is no longer there. */
const readIfThere = (f: string): Buffer | undefined => { try { return readFileSync(f); } catch (e: any) { if (e?.code === 'ENOENT' || e?.code === 'ENOTDIR') return undefined; throw e; } };
const maxFile = () => Number(process.env.OPSIS_MAX_FILE) || 2 ** 31 - 1;

export class Target {
  readonly id: string; readonly path: string; readonly name: string; readonly data: Buffer; readonly sha256: string; readonly ident: Ident;
  readonly session: Session; readonly virtual: boolean;
  load: LoadOpts = {};
  /** File modification date and date of last use. */
  mtime = 0; used = Date.now();
  #prog?: Program; #an?: Analysis; #dec?: Decompiler; #str?: StringIndex; #hashes?: any;
  /** Analysis objects attached by modules (APK, .NET, Rust…). */
  readonly slots = new Map<string, any>();
  constructor(session: Session, id: string, path: string, data: Buffer, virtual = false) {
    this.session = session; this.id = id; this.path = path; this.name = basename(path); this.data = data; this.virtual = virtual;
    this.sha256 = hashSha256(data);
    this.ident = identify(data, this.name);
  }
  get hashes() { return (this.#hashes ??= { md5: md5(this.data), sha1: sha1(this.data), sha256: this.sha256 }); }
  #native?: boolean;
  get isNative() { return !!this.load.lang || (this.#native ??= isNative(this.data)); }
  slot<T>(k: string, make: () => T): T { let v = this.slots.get(k); if (v === undefined) { v = make(); this.slots.set(k, v); } return v; }
  get program(): Program {
    if (!this.#prog) {
      if (!this.isNative) throw new NotNative(`“${this.name}” (${this.ident.desc}) is not a native binary. For a raw binary, reopen it with “lang” (e.g. ARM:LE:32:Cortex, MIPS:BE:32:default) and “base”.`);
      this.#prog = loadProgram(this.data, this.load);
      withStartup(this.#prog);
      attachApis(this.#prog);
      this.#apkJni(this.#prog);
      this.#applyNames();
    }
    return this.#prog;
  }
  /** Library opened from its APK (“app.apk!lib/x86/libx.so”): exact prototypes of the native methods, taken from the DEX. */
  #apkJni(p: Program) {
    const i = this.path.lastIndexOf('!');
    if (i < 0 || !p.exports.some((e) => e.name?.startsWith('Java_'))) return;
    const parent = this.path.slice(0, i);
    try {
      const data = [...this.session.targets.values()].find((t) => t.path === parent)?.data ?? readIfThere(parent);
      if (!data || identify(data, parent).type !== 'apk') return;
      const key = `${parent}:${data.length}`;
      let protos = APK_PROTOS.get(key);
      if (!protos) { protos = new Apk(data).nativePrototypes(); APK_PROTOS.set(key, protos); if (APK_PROTOS.size > 8) APK_PROTOS.delete(APK_PROTOS.keys().next().value!); }
      let n = 0;
      for (const e of p.exports) { const pr = e.name?.startsWith('Java_') ? protos.get(e.name) : undefined; if (pr) { try { p.types.parse(pr + ';'); n++; } catch { /* prototype skipped */ } } }
      if (n) this.notes.push(`${plural(n, 'exact JNI prototype')} taken from ${basename(parent)}`);
    } catch { /* unreadable APK: generic prototypes */ }
  }
  /** Loading notes (prototypes applied…). */
  readonly notes: string[] = [];
  get analyzed() { return !!this.#an; }
  get analysis(): Analysis {
    if (!this.#an) {
      const p = this.program;
      for (const h of this.session.preAnalysis) h(this, p);
      this.#an = new Analysis(p).run({ deadlineMs: Number(process.env.OPSIS_ANALYSIS_MS) || 180_000 });
      // Code the start-up copies to RAM: once known, its constants count, so the analysis is made again
      if (p.copies.length && settleCopies(p, (s) => this.#an!.coveredIn(s))) this.#an = new Analysis(p).run({ deadlineMs: Number(process.env.OPSIS_ANALYSIS_MS) || 180_000 });
      for (const n of this.session.db.notes(this.sha256, 'function')) { try { this.#an.define(n.addr); } catch { /* invalid address */ } }
      for (const h of this.session.postAnalysis) h(this, this.#an);
      this.#applyNames();
    }
    return this.#an;
  }
  get strings(): StringIndex { return (this.#str ??= new StringIndex(this.program)); }
  get decompiler(): Decompiler {
    if (!this.#dec) {
      const self = this;
      this.#dec = new Decompiler(this.analysis, { func: (a) => self.funcNotes(a), dataType: (a) => self.dataNotes(a) });
      for (const n of this.session.db.notes(this.sha256, 'type')) { try { this.program.types.parse(n.value); } catch { /* invalid type */ } }
    }
    return this.#dec;
  }
  /** Reapplies the names given by the user. */
  #applyNames() {
    const p = this.#prog!;
    for (const n of this.session.db.notes(this.sha256, 'name')) { p.addSym({ addr: n.addr, name: n.value, kind: this.#an?.funcs.has(n.addr) ? 'func' : 'data', size: 0, source: 'user' }); const f = this.#an?.funcs.get(n.addr); if (f) f.name = n.value; }
  }
  rename(addr: number, name: string | null) {
    this.session.db.setNote(this.sha256, 'name', addr, '', name);
    const p = this.program, f = this.#an?.funcs.get(addr);
    if (name) { p.symsAt.delete(addr); p.addSym({ addr, name, kind: f ? 'func' : 'data', size: 0, source: 'user' }); p.byName.set(name, addr); if (f) f.name = name; }
    else { this.trim(); return; } // the original name comes back with a new analysis
    this.#dec?.invalidate();
  }
  invalidate() { this.#dec?.invalidate(); }
  /** Restarts the analysis (symbols added afterwards). */
  reanalyze() { this.#dec?.close(); this.#dec = undefined; this.#an = undefined; this.#str = undefined; for (const k of ['rust', 'rust-roles', 'rust-calibrated', 'cppclasses', 'feats']) this.slots.delete(k); }
  funcNotes(a: number): FuncNotes | undefined {
    const db = this.session.db, rows = db.notes(this.sha256, undefined, a);
    if (!rows.length) { const c = db.notes(this.sha256, 'comment'); if (!c.length) return undefined; }
    const n: FuncNotes = {};
    for (const r of rows) {
      if (r.kind === 'proto') n.proto = r.value;
      else if (r.kind === 'noreturn') n.noreturn = r.value === '1';
      else if (r.kind === 'var') (n.vars ??= []).push({ name: r.key, ...JSON.parse(r.value) });
      else if (r.kind === 'goto') (n.forceGoto ??= []).push(JSON.parse(r.value));
      else if (r.kind === 'indirect') (n.indirect ??= []).push(JSON.parse(r.value));
    }
    const f = this.#an?.funcs.get(a);
    if (f) for (const c of db.notes(this.sha256, 'comment')) if (f.blocks.some((b) => c.addr >= b.start && c.addr < b.end)) (n.comments ??= []).push({ addr: c.addr, text: c.value });
    return n;
  }
  dataNotes(a: number): { name?: string; type?: string } | undefined {
    const ty = this.session.db.notes(this.sha256, 'dtype', a)[0]?.value, nm = this.session.db.notes(this.sha256, 'name', a)[0]?.value;
    return ty || nm ? { type: ty, name: nm } : undefined;
  }
  /** Resolves “name”, “0x140001000”, “module+0x10”, “file:0x400”. */
  addr(q: string | number): number {
    const p = this.program;
    if (typeof q === 'number') return q;
    const s = q.trim();
    const fo = s.match(/^(?:file|off(?:set)?):\s*(0x[0-9a-f]+|\d+)$/i);
    if (fo) { const a = p.fromFileOff(Number(fo[1])); if (a < 0) throw new InputError(`Offset ${fo[1]} is not loaded in memory.`); return a; }
    const rva = s.match(/^rva:\s*(0x[0-9a-f]+|\d+)$/i);
    if (rva) return p.imageBase + Number(rva[1]);
    const plus = s.match(/^(.+?)\s*([+-])\s*(0x[0-9a-f]+|\d+)$/i);
    if (plus && !/^0x[0-9a-f]+$/i.test(s)) { try { return this.addr(plus[1]) + Number(plus[3]) * (plus[2] === '-' ? -1 : 1); } catch { /* name containing a sign */ } }
    const exact = p.byName.get(s);
    if (exact !== undefined) return exact;
    if (/^0x[0-9a-f]+$/i.test(s)) { const a = p.toOff(BigInt(s)); if (a >= 0) return a; }
    if (/^\d+$/.test(s)) return Number(s);
    const m = s.match(/^(?:sub|fun|fcn|loc|g|dat)_?([0-9a-f]{3,16})$/i);
    if (m) { const a = p.toOff(BigInt('0x' + m[1])); if (p.mapped(a)) return a; }
    if (/^[0-9a-f]{4,16}$/i.test(s)) { const a = p.toOff(BigInt('0x' + s)); if (p.mapped(a)) return a; }
    const an = this.analysis;
    const l = s.toLowerCase();
    let hit: Func | undefined;
    const part: Func[] = [];
    for (const f of an.list) { const d = an.display(f); if (d === s || f.name === s) { hit = f; break; } if (d.toLowerCase().includes(l)) part.push(f); }
    if (hit) return hit.addr;
    if (part.length === 1) return part[0].addr;
    if (part.length > 1) { const base = part.filter((f) => bareName(an.display(f)).split(/::|\./).pop()!.toLowerCase() === l); if (base.length === 1) return base[0].addr; throw new InputError(`“${s}” matches ${plural(part.length, 'function')}: ${part.slice(0, 8).map((f) => `${an.display(f)} (${p.fmt(f.addr)})`).join(', ')}${part.length > 8 ? '…' : ''}. Give the address.`); }
    throw new InputError(`Address or name not found: “${s}”.`);
  }
  func(q: string | number): Func {
    const a = this.addr(q), an = this.analysis;
    const f = an.funcs.get(a) ?? an.containing(a);
    if (f) return f;
    if (this.program.isExec(a)) return an.define(a);
    throw new InputError(`${this.program.fmt(a)} is not in an executable area.`);
  }
  close() { this.#dec?.close(); this.#dec = undefined; }
  /** Frees what can be recomputed (analysis, decompiler, caches); the target stays open. */
  trim(): boolean { const had = !!this.#an || !!this.#prog || this.slots.size > 0; this.#dec?.close(); this.#dec = undefined; this.#an = undefined; this.#str = undefined; this.#prog = undefined; this.slots.clear(); return had; }
}

/** Is the path inside this folder (or the folder itself)? */
function within(dir: string, full: string): boolean { const n = (q: string) => (process.platform === 'win32' || process.platform === 'darwin' ? q.toLowerCase() : q), d = n(dir), p = n(full); return p === d || p.startsWith(d.endsWith(sep) ? d : d + sep); }
/** Memory above which the least recently used targets are lightened. */
const maxRss = () => (Number(process.env.OPSIS_MAX_MEMORY_MB) || Math.min(4096, Math.max(1024, totalmem() / 2 ** 21))) * 2 ** 20;

export class Session {
  readonly db: Db;
  readonly targets = new Map<string, Target>();
  current?: Target;
  policy: Policy;
  cwd: string;
  preAnalysis: ((t: Target, p: Program) => void)[] = [];
  postAnalysis: ((t: Target, a: Analysis) => void)[] = [];
  readonly jobs = new Map<string, Job>();
  #n = 0;
  constructor(db = new Db(), cwd = process.cwd()) { this.db = db; this.policy = readPolicy(); this.cwd = cwd; }
  need(p: Permission, what: string) { this.policy = readPolicy(); if (!this.policy[p]) throw new PolicyError(p, what); }
  path(p: string): string {
    const full = isAbsolute(p) ? resolve(p) : resolve(this.cwd, p);
    if (this.policy.roots.length && !this.policy.roots.some((r) => within(resolve(r), full))) throw new InputError(`“${full}” is outside the allowed folders (${this.policy.roots.join(', ')}).`);
    return full;
  }
  readFile(p: string): Buffer {
    const full = this.path(p); let fd: number;
    try { fd = openSync(full, 'r'); } catch (e: any) { if (e?.code === 'ENOENT' || e?.code === 'ENOTDIR') throw new InputError(`File not found: ${full}`); throw e; }
    try { // measured and read through the same descriptor
      const st = fstatSync(fd);
      if (st.isDirectory()) throw new InputError(`“${full}” is a folder: use “identify” (path), “app” or “batch”.`);
      if (st.size > maxFile()) throw new InputError(`File too large (${plural(st.size, 'byte')}, limit ${maxFile()}).`);
      return readFileSync(fd);
    } finally { closeSync(fd); }
  }
  open(path: string, load: LoadOpts = {}): Target {
    const full = this.path(path);
    if (!existsSync(full)) { const i = this.#inside(full); if (i) { const t = this.add(i.path, i.data, load, true); return t; } }
    for (const t of this.targets.values()) if (t.path === full && !t.virtual && JSON.stringify(t.load) === JSON.stringify(load)) { try { const st = statSync(full); if (st.size === t.data.length && (!t.mtime || st.mtimeMs === t.mtime)) { this.current = t; t.used = Date.now(); return t; } } catch { /* reread below */ } }
    const t = this.add(full, this.readFile(full), load);
    try { t.mtime = statSync(full).mtimeMs; } catch { /* file gone */ }
    return t;
  }
  /** A file inside a container, by its path: “C:\\app.zip!lib/a.jar/x.class”, or the same with slashes only. */
  #inside(full: string): { path: string; data: Buffer } | null {
    for (let p = full, k = 0; k < 64; k++) {
      const cut = Math.max(p.lastIndexOf('!'), p.lastIndexOf('/'), p.lastIndexOf('\\'));
      if (cut <= 0) return null;
      p = p.slice(0, cut);
      let st; try { st = statSync(p); } catch { continue; }
      if (!st.isFile()) return null;
      const b = this.readFile(p), n = p.split(/[\\/]/).pop()!, a = openCarrier(b, identify(b, n), n), e = a && inside(peel(a), full.slice(cut + 1).replace(/!/g, '/'));
      return e ? { path: `${p}!${e.path}`, data: e.read() } : null;
    }
    return null;
  }
  /** Adds in-memory content (item extracted from an archive, slice…). */
  add(path: string, data: Buffer, load: LoadOpts = {}, virtual = false): Target {
    const t = new Target(this, `t${++this.#n}`, path, data, virtual);
    t.load = load;
    this.targets.set(t.id, t);
    this.current = t;
    this.db.target(t.sha256, t.path, t.name, data.length, t.ident.type, { desc: t.ident.desc });
    // Caps the number of targets kept in memory.
    if (this.targets.size > 24) { const old = [...this.targets.values()].find((x) => x !== t); if (old) this.close(old.id); }
    return t;
  }
  /** Lightens the least recently used targets if memory exceeds the limit. */
  relieve(keep?: Target) {
    if (process.memoryUsage.rss() < maxRss()) return 0;
    let n = 0;
    for (const t of [...this.targets.values()].filter((x) => x !== keep && x !== this.current).sort((a, b) => a.used - b.used)) { if (!t.trim()) continue; n++; if (n >= 3 || process.memoryUsage.rss() < maxRss()) break; }
    return n;
  }
  get(q?: string): Target { const t = this.#get(q); t.used = Date.now(); return t; }
  #get(q?: string): Target {
    if (!q) { if (!this.current) throw new InputError('No target open. Use “open” with a path, or pass “target”.'); return this.current; }
    const t = this.targets.get(q) ?? [...this.targets.values()].reverse().find((x) => x.name === q || x.path === q || (q.length >= 8 && x.sha256.startsWith(q)));
    if (t) return t;
    return this.open(q);
  }
  close(id: string): boolean { const t = this.targets.get(id); if (!t) return false; t.close(); this.targets.delete(id); if (this.current === t) this.current = [...this.targets.values()].pop(); return true; }
  dispose() { for (const t of this.targets.values()) t.close(); this.targets.clear(); this.db.close(); }
}

export interface Job { id: string; title: string; status: 'running' | 'done' | 'failed' | 'cancelled'; done: number; total: number; message: string; started: number; ended?: number; result?: any; error?: string; abort: AbortController }
