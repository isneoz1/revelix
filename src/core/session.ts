// Session : cibles ouvertes, analyses à la demande, annotations, politique d'exécution.
import { readFileSync, statSync, existsSync, writeFileSync, openSync, readSync, closeSync } from 'node:fs';
import { basename, join, resolve, isAbsolute, sep } from 'node:path';
import { totalmem } from 'node:os';
import { Db } from './db.ts';
import { InputError } from './schema.ts';
import { sha256 as hashSha256, sha1, md5 } from '../util/bin.ts';
import { identify, type Ident } from '../formats/identify.ts';
import { loadProgram, isNative, Program } from '../native/program.ts';
import { Analysis, type Func } from '../native/analyze.ts';
import { Decompiler, type FuncNotes } from '../native/decompile.ts';
import { StringIndex } from '../native/strings.ts';
import { attachApis } from '../native/apidb.ts';
import { Apk } from '../mobile/apk.ts';

/** Prototypes JNI déjà calculés, par APK parent. */
const APK_PROTOS = new Map<string, Map<string, string>>();
import { dataDir } from '../util/paths.ts';

export type Permission = 'exec' | 'network' | 'device' | 'write';
export interface Policy { exec: boolean; network: boolean; device: boolean; write: boolean; roots: string[] }
const policyFile = () => join(dataDir(), 'policy.json');
export function readPolicy(): Policy {
  const d: Policy = { exec: false, network: false, device: false, write: true, roots: [] };
  try { Object.assign(d, JSON.parse(readFileSync(policyFile(), 'utf8'))); } catch { /* valeurs par défaut */ }
  for (const k of ['exec', 'network', 'device', 'write'] as const) { const e = process.env[`REVELIX_ALLOW_${k.toUpperCase()}`]; if (e !== undefined) d[k] = /^(1|true|yes|oui|on)$/i.test(e); }
  return d;
}
export function writePolicy(p: Policy) { writeFileSync(policyFile(), JSON.stringify(p, null, 2)); }
export class PolicyError extends Error {
  perm: Permission;
  constructor(perm: Permission, what: string) {
    const D: Record<Permission, string> = { exec: 'exécuter un programme', network: 'accéder au réseau', device: 'agir sur un appareil', write: 'écrire des fichiers' };
    super(`Action bloquée par la politique de sécurité : ${what} demande l'autorisation de ${D[perm]}. L'utilisateur peut l'accorder avec « revelix policy allow ${perm} » (ou REVELIX_ALLOW_${perm.toUpperCase()}=1).`);
    this.perm = perm;
  }
}

export interface LoadOpts { lang?: string; base?: number; entry?: number; arch?: string; compiler?: string; context?: Record<string, number> }
const maxFile = () => Number(process.env.REVELIX_MAX_FILE) || 2 ** 31 - 1;

export class Target {
  readonly id: string; readonly path: string; readonly name: string; readonly data: Buffer; readonly sha256: string; readonly ident: Ident;
  readonly session: Session; readonly virtual: boolean;
  load: LoadOpts = {};
  /** Date de modification du fichier et date de dernier usage. */
  mtime = 0; used = Date.now();
  #prog?: Program; #an?: Analysis; #dec?: Decompiler; #str?: StringIndex; #hashes?: any;
  /** Objets d'analyse attachés par les modules (APK, .NET, Rust…). */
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
      if (!this.isNative) throw new InputError(`« ${this.name} » (${this.ident.desc}) n'est pas un binaire natif. Pour un binaire brut, rouvrez-le avec « lang » (ex. ARM:LE:32:Cortex, MIPS:BE:32:default) et « base ».`);
      this.#prog = loadProgram(this.data, this.load);
      attachApis(this.#prog);
      this.#apkJni(this.#prog);
      this.#applyNames();
    }
    return this.#prog;
  }
  /** Bibliothèque ouverte depuis son APK (« app.apk!lib/x86/libx.so ») : prototypes exacts des méthodes natives, tirés du DEX. */
  #apkJni(p: Program) {
    const i = this.path.lastIndexOf('!');
    if (i < 0 || !p.exports.some((e) => e.name?.startsWith('Java_'))) return;
    const parent = this.path.slice(0, i);
    try {
      const data = [...this.session.targets.values()].find((t) => t.path === parent)?.data ?? (existsSync(parent) ? readFileSync(parent) : undefined);
      if (!data || identify(data, parent).type !== 'apk') return;
      const key = `${parent}:${data.length}`;
      let protos = APK_PROTOS.get(key);
      if (!protos) { protos = new Apk(data).nativePrototypes(); APK_PROTOS.set(key, protos); if (APK_PROTOS.size > 8) APK_PROTOS.delete(APK_PROTOS.keys().next().value!); }
      let n = 0;
      for (const e of p.exports) { const pr = e.name?.startsWith('Java_') ? protos.get(e.name) : undefined; if (pr) { try { p.types.parse(pr + ';'); n++; } catch { /* prototype ignoré */ } } }
      if (n) this.notes.push(`${n} prototype(s) JNI exact(s) tiré(s) de ${basename(parent)}`);
    } catch { /* APK illisible : prototypes génériques */ }
  }
  /** Remarques de chargement (prototypes appliqués…). */
  readonly notes: string[] = [];
  get analyzed() { return !!this.#an; }
  get analysis(): Analysis {
    if (!this.#an) {
      const p = this.program;
      for (const h of this.session.preAnalysis) h(this, p);
      this.#an = new Analysis(p).run({ deadlineMs: Number(process.env.REVELIX_ANALYSIS_MS) || 180_000 });
      for (const n of this.session.db.notes(this.sha256, 'function')) { try { this.#an.define(n.addr); } catch { /* adresse invalide */ } }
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
      for (const n of this.session.db.notes(this.sha256, 'type')) { try { this.program.types.parse(n.value); } catch { /* type invalide */ } }
    }
    return this.#dec;
  }
  /** Réapplique les noms donnés par l'utilisateur. */
  #applyNames() {
    const p = this.#prog!;
    for (const n of this.session.db.notes(this.sha256, 'name')) { p.addSym({ addr: n.addr, name: n.value, kind: this.#an?.funcs.has(n.addr) ? 'func' : 'data', size: 0, source: 'user' }); const f = this.#an?.funcs.get(n.addr); if (f) f.name = n.value; }
  }
  rename(addr: number, name: string | null) {
    this.session.db.setNote(this.sha256, 'name', addr, '', name);
    const p = this.program, f = this.#an?.funcs.get(addr);
    if (name) { p.symsAt.delete(addr); p.addSym({ addr, name, kind: f ? 'func' : 'data', size: 0, source: 'user' }); p.byName.set(name, addr); if (f) f.name = name; }
    else { this.trim(); return; } // le nom d'origine revient avec une nouvelle analyse
    this.#dec?.invalidate();
  }
  invalidate() { this.#dec?.invalidate(); }
  /** Recommence l'analyse (symboles ajoutés après coup). */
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
  /** Résout « nom », « 0x140001000 », « module+0x10 », « fichier:0x400 ». */
  addr(q: string | number): number {
    const p = this.program;
    if (typeof q === 'number') return q;
    const s = q.trim();
    const fo = s.match(/^(?:file|fichier|off(?:set)?):\s*(0x[0-9a-f]+|\d+)$/i);
    if (fo) { const a = p.fromFileOff(Number(fo[1])); if (a < 0) throw new InputError(`Le décalage ${fo[1]} n'est pas chargé en mémoire.`); return a; }
    const rva = s.match(/^rva:\s*(0x[0-9a-f]+|\d+)$/i);
    if (rva) return p.imageBase + Number(rva[1]);
    const plus = s.match(/^(.+?)\s*([+-])\s*(0x[0-9a-f]+|\d+)$/i);
    if (plus && !/^0x[0-9a-f]+$/i.test(s)) { try { return this.addr(plus[1]) + Number(plus[3]) * (plus[2] === '-' ? -1 : 1); } catch { /* nom contenant un signe */ } }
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
    if (part.length > 1) { const base = part.filter((f) => an.display(f).replace(/<.*>/g, '').replace(/\(.*$/, '').split(/::|\./).pop()!.toLowerCase() === l); if (base.length === 1) return base[0].addr; throw new InputError(`« ${s} » correspond à ${part.length} fonctions : ${part.slice(0, 8).map((f) => `${an.display(f)} (${p.fmt(f.addr)})`).join(', ')}${part.length > 8 ? '…' : ''}. Précisez l'adresse.`); }
    throw new InputError(`Adresse ou nom introuvable : « ${s} ».`);
  }
  func(q: string | number): Func {
    const a = this.addr(q), an = this.analysis;
    const f = an.funcs.get(a) ?? an.containing(a);
    if (f) return f;
    if (this.program.isExec(a)) return an.define(a);
    throw new InputError(`${this.program.fmt(a)} n'est pas dans une zone exécutable.`);
  }
  close() { this.#dec?.close(); this.#dec = undefined; }
  /** Libère ce qui peut être recalculé (analyse, décompilateur, caches) ; la cible reste ouverte. */
  trim(): boolean { const had = !!this.#an || !!this.#prog || this.slots.size > 0; this.#dec?.close(); this.#dec = undefined; this.#an = undefined; this.#str = undefined; this.#prog = undefined; this.slots.clear(); return had; }
}

/** Le chemin est-il dans ce dossier (ou ce dossier lui-même) ? */
function within(dir: string, full: string): boolean { const n = (q: string) => (process.platform === 'win32' || process.platform === 'darwin' ? q.toLowerCase() : q), d = n(dir), p = n(full); return p === d || p.startsWith(d.endsWith(sep) ? d : d + sep); }
/** Mémoire au-delà de laquelle les cibles les moins récentes sont allégées. */
const maxRss = () => (Number(process.env.REVELIX_MAX_MEMORY_MB) || Math.min(4096, Math.max(1024, totalmem() / 2 ** 21))) * 2 ** 20;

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
    if (this.policy.roots.length && !this.policy.roots.some((r) => within(resolve(r), full))) throw new InputError(`« ${full} » est hors des dossiers autorisés (${this.policy.roots.join(', ')}).`);
    return full;
  }
  readFile(p: string): Buffer {
    const full = this.path(p);
    if (!existsSync(full)) throw new InputError(`Fichier introuvable : ${full}`);
    const st = statSync(full);
    if (st.isDirectory()) throw new InputError(`« ${full} » est un dossier : utilisez « identify » (path), « app » ou « batch ».`);
    if (st.size > maxFile()) { const b = Buffer.alloc(64 << 20), fd = openSync(full, 'r'); try { readSync(fd, b, 0, b.length, 0); } finally { closeSync(fd); } throw new InputError(`Fichier trop volumineux (${st.size} octets, limite ${maxFile()}).`); }
    return readFileSync(full);
  }
  open(path: string, load: LoadOpts = {}): Target {
    const full = this.path(path);
    for (const t of this.targets.values()) if (t.path === full && !t.virtual && JSON.stringify(t.load) === JSON.stringify(load)) { try { const st = statSync(full); if (st.size === t.data.length && (!t.mtime || st.mtimeMs === t.mtime)) { this.current = t; t.used = Date.now(); return t; } } catch { /* relu ci-dessous */ } }
    const t = this.add(full, this.readFile(full), load);
    try { t.mtime = statSync(full).mtimeMs; } catch { /* fichier disparu */ }
    return t;
  }
  /** Ajoute un contenu en mémoire (élément extrait d'une archive, tranche…). */
  add(path: string, data: Buffer, load: LoadOpts = {}, virtual = false): Target {
    const t = new Target(this, `t${++this.#n}`, path, data, virtual);
    t.load = load;
    this.targets.set(t.id, t);
    this.current = t;
    this.db.target(t.sha256, t.path, t.name, data.length, t.ident.type, { desc: t.ident.desc });
    // Limite le nombre de cibles gardées en mémoire.
    if (this.targets.size > 24) { const old = [...this.targets.values()].find((x) => x !== t); if (old) this.close(old.id); }
    return t;
  }
  /** Allège les cibles les moins récemment utilisées si la mémoire dépasse la limite. */
  relieve(keep?: Target) {
    if (process.memoryUsage.rss() < maxRss()) return 0;
    let n = 0;
    for (const t of [...this.targets.values()].filter((x) => x !== keep && x !== this.current).sort((a, b) => a.used - b.used)) { if (!t.trim()) continue; n++; if (n >= 3 || process.memoryUsage.rss() < maxRss()) break; }
    return n;
  }
  get(q?: string): Target { const t = this.#get(q); t.used = Date.now(); return t; }
  #get(q?: string): Target {
    if (!q) { if (!this.current) throw new InputError('Aucune cible ouverte. Utilisez « open » avec un chemin, ou passez « target ».'); return this.current; }
    const t = this.targets.get(q) ?? [...this.targets.values()].reverse().find((x) => x.name === q || x.path === q || (q.length >= 8 && x.sha256.startsWith(q)));
    if (t) return t;
    return this.open(q);
  }
  close(id: string): boolean { const t = this.targets.get(id); if (!t) return false; t.close(); this.targets.delete(id); if (this.current === t) this.current = [...this.targets.values()].pop(); return true; }
  dispose() { for (const t of this.targets.values()) t.close(); this.targets.clear(); this.db.close(); }
}

export interface Job { id: string; title: string; status: 'en cours' | 'terminé' | 'échec' | 'annulé'; done: number; total: number; message: string; started: number; ended?: number; result?: any; error?: string; abort: AbortController }
