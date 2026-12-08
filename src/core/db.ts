// Persistent knowledge base (SQLite built into Node): targets, annotations, evidence, questions, cache.
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import { deflateSync, inflateSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { dataDir } from '../util/paths.ts';
import { cutText } from '../util/cut.ts';

/** Database in the data folder; the one with the old name (rea2.db) is taken over if it is the only one. */
function defaultDb(): string { const d = dataDir(), f = join(d, 'revelix.db'), old = join(d, 'rea2.db'); return !existsSync(f) && existsSync(old) ? old : f; }

export type NoteKind = 'name' | 'comment' | 'proto' | 'var' | 'dtype' | 'type' | 'bookmark' | 'tag' | 'noreturn' | 'goto' | 'indirect' | 'function';
export interface Note { id: number; kind: NoteKind; addr: number; key: string; value: string; ts: number }
export interface Evidence { id: string; sha: string; tool: string; args: any; summary: string; ts: number; size: number }

const canon = (v: any): string => {
  if (v === null || typeof v !== 'object') return JSON.stringify(typeof v === 'bigint' ? v.toString() : v) ?? 'null';
  if (v instanceof Uint8Array) return JSON.stringify(Buffer.from(v).toString('base64'));
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
};
export { canon };

export class Db {
  #d: DatabaseSync;
  readonly path: string;
  constructor(path = defaultDb()) {
    this.path = path;
    this.#d = new DatabaseSync(path);
    this.#d.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=4000;
      CREATE TABLE IF NOT EXISTS targets(sha TEXT PRIMARY KEY, path TEXT, name TEXT, size INTEGER, kind TEXT, meta TEXT, first INTEGER, last INTEGER);
      CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, sha TEXT, kind TEXT, addr INTEGER, key TEXT, value TEXT, ts INTEGER);
      CREATE UNIQUE INDEX IF NOT EXISTS notes_u ON notes(sha, kind, addr, key);
      CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, sha TEXT, kind TEXT, addr INTEGER, key TEXT, old TEXT, new TEXT, ts INTEGER);
      CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, sha TEXT, tool TEXT, args TEXT, summary TEXT, body BLOB, size INTEGER, ts INTEGER);
      CREATE INDEX IF NOT EXISTS ev_sha ON evidence(sha, ts);
      CREATE TABLE IF NOT EXISTS unknowns(id INTEGER PRIMARY KEY, sha TEXT, question TEXT, status TEXT, resolution TEXT, evidence TEXT, rev INTEGER DEFAULT 1, ts INTEGER);
      CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY, body BLOB, ts INTEGER);
      CREATE TABLE IF NOT EXISTS feats(sha TEXT, addr INTEGER, name TEXT, exact TEXT, fuzzy TEXT, vec BLOB, size INTEGER, PRIMARY KEY(sha, addr));
      CREATE INDEX IF NOT EXISTS feats_e ON feats(exact); CREATE INDEX IF NOT EXISTS feats_f ON feats(fuzzy);
      CREATE VIRTUAL TABLE IF NOT EXISTS journal USING fts5(sha UNINDEXED, kind UNINDEXED, ref UNINDEXED, body);`);
    // Knowledge bases written by Revelix 2.x stored the question states in French: converted once, in place.
    this.#d.exec(`UPDATE unknowns SET status = CASE status WHEN 'ouverte' THEN 'open' WHEN 'résolue' THEN 'resolved' WHEN 'abandonnée' THEN 'abandoned' END
      WHERE status IN ('ouverte', 'résolue', 'abandonnée');`);
  }
  close() { this.#d.close(); }
  get raw() { return this.#d; }

  target(sha: string, path: string, name: string, size: number, kind: string, meta: any) {
    const now = Date.now();
    this.#d.prepare('INSERT INTO targets VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(sha) DO UPDATE SET path=excluded.path, name=excluded.name, kind=excluded.kind, meta=excluded.meta, last=excluded.last').run(sha, path, name, size, kind, JSON.stringify(meta ?? {}), now, now);
  }
  targets(): any[] { return this.#d.prepare('SELECT sha, path, name, size, kind, first, last FROM targets ORDER BY last DESC LIMIT 200').all() as any[]; }

  setNote(sha: string, kind: NoteKind, addr: number, key: string, value: string | null) {
    const old = this.#d.prepare('SELECT value FROM notes WHERE sha=? AND kind=? AND addr=? AND key=?').get(sha, kind, addr, key) as any;
    this.#d.prepare('INSERT INTO history(sha,kind,addr,key,old,new,ts) VALUES(?,?,?,?,?,?,?)').run(sha, kind, addr, key, old?.value ?? null, value, Date.now());
    if (value === null) this.#d.prepare('DELETE FROM notes WHERE sha=? AND kind=? AND addr=? AND key=?').run(sha, kind, addr, key);
    else this.#d.prepare('INSERT INTO notes(sha,kind,addr,key,value,ts) VALUES(?,?,?,?,?,?) ON CONFLICT(sha,kind,addr,key) DO UPDATE SET value=excluded.value, ts=excluded.ts').run(sha, kind, addr, key, value, Date.now());
  }
  notes(sha: string, kind?: NoteKind, addr?: number): Note[] {
    let q = 'SELECT id,kind,addr,key,value,ts FROM notes WHERE sha=?';
    const a: any[] = [sha];
    if (kind) { q += ' AND kind=?'; a.push(kind); }
    if (addr !== undefined) { q += ' AND addr=?'; a.push(addr); }
    return this.#d.prepare(q + ' ORDER BY addr').all(...a) as any;
  }
  /** Undoes the last n changes. */
  undo(sha: string, n = 1): any[] {
    const rows = this.#d.prepare('SELECT * FROM history WHERE sha=? ORDER BY id DESC LIMIT ?').all(sha, n) as any[];
    for (const r of rows) {
      if (r.old === null) this.#d.prepare('DELETE FROM notes WHERE sha=? AND kind=? AND addr=? AND key=?').run(sha, r.kind, r.addr, r.key);
      else this.#d.prepare('INSERT INTO notes(sha,kind,addr,key,value,ts) VALUES(?,?,?,?,?,?) ON CONFLICT(sha,kind,addr,key) DO UPDATE SET value=excluded.value').run(sha, r.kind, r.addr, r.key, r.old, Date.now());
      this.#d.prepare('DELETE FROM history WHERE id=?').run(r.id);
    }
    return rows;
  }
  history(sha: string, limit = 50): any[] { return this.#d.prepare('SELECT kind,addr,key,old,new,ts FROM history WHERE sha=? ORDER BY id DESC LIMIT ?').all(sha, limit) as any[]; }

  addEvidence(sha: string, tool: string, args: any, result: any, summary: string): string {
    const body = canon({ tool, args, sha, result });
    const id = 'ev_' + createHash('sha256').update(body).digest('hex').slice(0, 20);
    this.#d.prepare('INSERT OR IGNORE INTO evidence VALUES(?,?,?,?,?,?,?,?)').run(id, sha, tool, JSON.stringify(args), cutText(summary, 400), deflateSync(body), body.length, Date.now());
    return id;
  }
  evidence(id: string): any | undefined {
    const r = this.#d.prepare('SELECT body, ts FROM evidence WHERE id=?').get(id) as any;
    return r ? { id, ts: r.ts, ...JSON.parse(inflateSync(r.body).toString('utf8')) } : undefined;
  }
  listEvidence(sha?: string, limit = 100, tool?: string): Evidence[] {
    const w: string[] = [], a: any[] = [];
    if (sha) { w.push('sha=?'); a.push(sha); }
    if (tool) { w.push('tool=?'); a.push(tool); }
    return (this.#d.prepare(`SELECT id,sha,tool,args,summary,ts,size FROM evidence ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY ts DESC LIMIT ?`).all(...a, limit) as any[]).map((r) => ({ ...r, args: JSON.parse(r.args) }));
  }
  deleteEvidence(sha: string): number { return Number(this.#d.prepare('DELETE FROM evidence WHERE sha=?').run(sha).changes); }

  addUnknown(sha: string, question: string): number { return Number(this.#d.prepare("INSERT INTO unknowns(sha,question,status,ts) VALUES(?,?,'open',?)").run(sha, question, Date.now()).lastInsertRowid); }
  updateUnknown(id: number, status: string, resolution?: string, evidence?: string): boolean { return this.#d.prepare('UPDATE unknowns SET status=?, resolution=coalesce(?,resolution), evidence=coalesce(?,evidence), rev=rev+1, ts=? WHERE id=?').run(status, resolution ?? null, evidence ?? null, Date.now(), id).changes > 0; }
  unknowns(sha?: string): any[] { return (sha ? this.#d.prepare('SELECT * FROM unknowns WHERE sha=? ORDER BY id').all(sha) : this.#d.prepare('SELECT * FROM unknowns ORDER BY id DESC LIMIT 200').all()) as any[]; }

  cacheGet(key: string): any { const r = this.#d.prepare('SELECT body FROM cache WHERE key=?').get(key) as any; return r ? JSON.parse(inflateSync(r.body).toString('utf8')) : undefined; }
  cacheSet(key: string, v: any) { this.#d.prepare('INSERT OR REPLACE INTO cache VALUES(?,?,?)').run(key, deflateSync(JSON.stringify(v)), Date.now()); }
  purge(days: number): number { const t = Date.now() - days * 864e5; return Number(this.#d.prepare('DELETE FROM cache WHERE ts<?').run(t).changes) + Number(this.#d.prepare('DELETE FROM evidence WHERE ts<?').run(t).changes); }

  putFeats(sha: string, rows: { addr: number; name: string; exact: string; fuzzy: string; vec: Float32Array; size: number }[]) {
    this.#d.exec('BEGIN');
    try {
      const st = this.#d.prepare('INSERT OR REPLACE INTO feats VALUES(?,?,?,?,?,?,?)');
      for (const r of rows) st.run(sha, r.addr, r.name, r.exact, r.fuzzy, Buffer.from(r.vec.buffer, r.vec.byteOffset, r.vec.byteLength), r.size);
      this.#d.exec('COMMIT');
    } catch (e) { this.#d.exec('ROLLBACK'); throw e; }
  }
  featsByHash(col: 'exact' | 'fuzzy', h: string, notSha: string, limit = 20): any[] { return this.#d.prepare(`SELECT f.sha, f.addr, f.name, f.size, t.name AS target FROM feats f LEFT JOIN targets t ON t.sha=f.sha WHERE f.${col}=? AND f.sha<>? LIMIT ?`).all(h, notSha, limit) as any[]; }
  feats(sha: string): any[] { return this.#d.prepare('SELECT addr,name,exact,fuzzy,vec,size FROM feats WHERE sha=?').all(sha) as any[]; }
  featTargets(): any[] { return this.#d.prepare('SELECT f.sha, t.name, t.path, count(*) AS n FROM feats f LEFT JOIN targets t ON t.sha=f.sha GROUP BY f.sha').all() as any[]; }

  log(sha: string, kind: string, ref: string, body: string) { this.#d.prepare('INSERT INTO journal(sha,kind,ref,body) VALUES(?,?,?,?)').run(sha, kind, ref, body); }
  searchLog(q: string, sha?: string, limit = 30): any[] { return this.#d.prepare(`SELECT sha,kind,ref,snippet(journal,3,'“','”','…',24) AS excerpt FROM journal WHERE journal MATCH ? ${sha ? 'AND sha=?' : ''} ORDER BY rank LIMIT ?`).all(...([q, ...(sha ? [sha] : []), limit] as any[])) as any[]; }
  stats() { const n = (t: string) => (this.#d.prepare(`SELECT count(*) AS n FROM ${t}`).get() as any).n; return { targets: n('targets'), annotations: n('notes'), evidence: n('evidence'), questions: n('unknowns'), signatures: n('feats') }; }
}
