// Go binaries: version and modules (buildinfo), pclntab table (functions, files, lines), types and interfaces.
import type { Program, Seg } from './program.ts';
import { plural } from '../util/cut.ts';

export interface GoFunc { addr: number; end: number; name: string; file: string; line: number; args: number; pkg: string }
export interface GoField { name: string; type: string; offset: number; embedded: boolean; tag: string }
export interface GoType { addr: number; name: string; kind: string; size: number; pkg: string; elem?: string; fields?: GoField[]; methods?: { name: string; addr: number }[]; imethods?: string[] }
export interface GoInfo { version: string; path: string; main: string; deps: { path: string; version: string; sum: string; replace?: string }[]; settings: Record<string, string>; tab: string; funcs: GoFunc[]; files: string[]; textStart: number; warnings: string[] }

const KIND = ['invalid', 'bool', 'int', 'int8', 'int16', 'int32', 'int64', 'uint', 'uint8', 'uint16', 'uint32', 'uint64', 'uintptr', 'float32', 'float64', 'complex64', 'complex128', 'array', 'chan', 'func', 'interface', 'map', 'ptr', 'slice', 'string', 'struct', 'unsafe.Pointer'];
/** Package of a Go symbol: “github.com/a/b.(*T).M” → “github.com/a/b”. */
export function goPackage(n: string): string {
  if (n.startsWith('type:') || n.startsWith('type..')) return 'type';
  const s = n.replace(/%2e/g, '.'), b = s.indexOf('['), h = b >= 0 ? s.slice(0, b) : s, k = h.lastIndexOf('/'), d = h.indexOf('.', k + 1);
  return d > 0 ? h.slice(0, d) : '';
}
function findTab(p: Program): number[] {
  const out: number[] = [];
  for (const s of p.segs) if (/gopclntab/.test(s.name)) out.push(s.start);
  const le = p.arch.le, ok = (a: number, d: Uint8Array, i: number): boolean => { const m = (le ? d[i] | (d[i + 1] << 8) | (d[i + 2] << 16) | (d[i + 3] << 24) : (d[i] << 24) | (d[i + 1] << 16) | (d[i + 2] << 8) | d[i + 3]) >>> 0; return [0xfffffff1, 0xfffffff0, 0xfffffffa, 0xfffffffb].includes(m) && d[i + 4] === 0 && d[i + 5] === 0 && [1, 2, 4].includes(d[i + 6]) && (d[i + 7] === 4 || d[i + 7] === 8) && !out.includes(a); };
  if (!out.length) for (const s of p.segs) { if (s.x && p.format === 'PE') continue; const d = s.data; for (let i = d.indexOf(le ? 0xff : 0xff); i >= 0 && i + 64 < d.length; i = d.indexOf(0xff, i + 1)) { const st = le ? i - 1 : i; if (st >= 0 && ok(s.start + st, d, st)) out.push(s.start + st); } }
  return out;
}
function uv(d: Uint8Array, o: number): [number, number] { let v = 0, sh = 1, b: number; do { b = d[o++] ?? 0; v += (b & 0x7f) * sh; sh *= 128; } while (b & 0x80 && sh < 2 ** 40); return [v, o]; }

/** Reads buildinfo, wherever it is. */
function buildInfo(p: Program, g: GoInfo) {
  const mg = Buffer.from('\xff Go buildinf:', 'latin1');
  for (const s of p.segs) {
    if (s.x) continue;
    const d = Buffer.from(s.data.buffer, s.data.byteOffset, s.data.length), i = d.indexOf(mg);
    if (i < 0) continue;
    const ps = d[i + 14], fl = d[i + 15];
    let ver = '', mod: Buffer = Buffer.alloc(0);
    if (fl & 2) { let [n, o] = uv(d, i + 32); ver = d.toString('utf8', o, o + n); o += n; [n, o] = uv(d, o); mod = d.subarray(o, o + n); }
    else {
      const be = fl & 1, P = (a: number) => { const t = p.ptrs.get(a); return t !== undefined ? t : be ? Number(p.read(a, ps)!.reduce((v, x) => v * 256n + BigInt(x), 0n)) : p.num(a, ps); };
      const S = (a: number): Buffer => { const q = P(a), n = P(a + ps); const b = n > 0 && n < 1 << 20 ? p.read(q, n) : null; return b ? Buffer.from(b) : Buffer.alloc(0); };
      ver = S(P(s.start + i + 16)).toString('utf8'); mod = S(P(s.start + i + 16 + ps));
    }
    g.version = ver;
    let t = mod.toString('utf8');
    if (mod.length >= 33 && mod[mod.length - 17] === 10) t = mod.subarray(16, mod.length - 16).toString('utf8');
    modLines(t, g);
    return;
  }
  // Without a header (.go.buildinfo section dropped by the linker, reworked binary): the module string remains
  // in the data, framed by the cmd/go sentinels (modload.infoStart / infoEnd), which “go version -m” does not look for.
  const a = Buffer.from('3077af0c9274080241e1c107e6d618e6', 'hex'), z = Buffer.from('f932433186182072008242104116d8f2', 'hex');
  for (const s of [...p.segs.filter((q) => !q.x), ...p.segs.filter((q) => q.x)]) {
    const d = Buffer.from(s.data.buffer, s.data.byteOffset, s.data.length), i = d.indexOf(a);
    if (i < 0) continue;
    const j = d.indexOf(z, i + 16);
    if (j < 0 || j - i > 1 << 20) continue;
    modLines(d.toString('utf8', i + 16, j), g);
    g.warnings.push('buildinfo header missing: modules read from the modinfo string (cmd/go sentinels)');
    return;
  }
}
/**
 * Go modules read directly from the bytes of a file (without loading it): modinfo string between the
 *  cmd/go sentinels, and Go version. To quickly inventory a whole folder.
 */
export function goModulesRaw(b: Uint8Array): { version: string; path: string; main: string; deps: GoInfo['deps'] } | null {
  const d = Buffer.from(b.buffer, b.byteOffset, b.byteLength), a = Buffer.from('3077af0c9274080241e1c107e6d618e6', 'hex'), z = Buffer.from('f932433186182072008242104116d8f2', 'hex');
  const i = d.indexOf(a);
  if (i < 0) return null;
  const j = d.indexOf(z, i + 16);
  if (j < 0 || j - i > 1 << 20) return null;
  const g: GoInfo = { version: '', path: '', main: '', deps: [], settings: {}, tab: '', funcs: [], files: [], textStart: 0, warnings: [] };
  modLines(d.toString('utf8', i + 16, j), g);
  const v = /go1\.\d{1,2}(?:\.\d{1,2})?(?:rc\d|beta\d)?/.exec(d.toString('latin1', Math.max(0, i - 4096), i))?.[0] ?? /go1\.\d{1,2}(?:\.\d{1,2})?/.exec(d.toString('latin1', 0, Math.min(d.length, 64 << 20)))?.[0] ?? '';
  return { version: v, path: g.path, main: g.main, deps: g.deps };
}
function modLines(t: string, g: GoInfo) {
  for (const l of t.split('\n')) {
    const c = l.split('\t');
    if (c.length < 2 || !c[1]) continue; // empty or damaged line
    if (c[0] === 'path') g.path = c[1]; else if (c[0] === 'mod') g.main = `${c[1]} ${c[2] ?? ''}`.trim(); else if (c[0] === 'dep') g.deps.push({ path: c[1], version: c[2] ?? '', sum: c[3] ?? '' }); else if (c[0] === '=>' && g.deps.length) g.deps[g.deps.length - 1].replace = `${c[1]} ${c[2] ?? ''}`.trim(); else if (c[0] === 'build') { const k = c[1].indexOf('='); if (k > 0) g.settings[c[1].slice(0, k)] = c[1].slice(k + 1); }
  }
}
export function goInfo(p: Program): GoInfo | null {
  const tabs = findTab(p);
  const g: GoInfo = { version: '', path: '', main: '', deps: [], settings: {}, tab: '', funcs: [], files: [], textStart: 0, warnings: [] };
  buildInfo(p, g);
  if (!g.version) for (const q of p.segs) { if (q.x) continue; const d = Buffer.from(q.data.buffer, q.data.byteOffset, q.data.length); let m = ''; for (let i = d.indexOf('go1.'); i >= 0; i = d.indexOf('go1.', i + 4)) { const t = d.toString('latin1', i, i + 24).match(/^go1\.\d{1,2}(\.\d{1,2})?(rc\d|beta\d)?/)?.[0] ?? ''; if (t.split('.').length > m.split('.').length || (!m && t)) m = t; } if (m) { g.version = m; break; } }
  let best: { funcs: GoFunc[]; files: string[]; tab: string; text: number } | null = null;
  for (const t of tabs) { try { const r = readTab(p, t); if (r && (!best || r.funcs.length > best.funcs.length)) best = r; } catch { /* other candidate */ } }
  if (best) Object.assign(g, { funcs: best.funcs, files: best.files, tab: best.tab, textStart: best.text });
  return g.version || best ? g : null;
}
function readTab(p: Program, t: number): { funcs: GoFunc[]; files: string[]; tab: string; text: number } | null {
  const mg = p.num(t, 4) >>> 0, ps = p.u8(t + 7), P = (i: number) => { const a = t + 8 + i * ps, r = p.ptrs.get(a); return r !== undefined ? r : p.num(a, ps); };
  const ver = mg === 0xfffffff1 ? '1.20' : mg === 0xfffffff0 ? '1.18' : mg === 0xfffffffa ? '1.16' : mg === 0xfffffffb ? '1.2' : '';
  if (!ver) return null;
  const n = P(0);
  if (n < 1 || n > 4_000_000) return null;
  const new18 = ver === '1.20' || ver === '1.18', v16 = ver === '1.16';
  const textSeg = p.segs.find((s) => s.x && /^(\.text|__text)$/.test(s.name)) ?? p.segs.find((s) => s.x);
  let text = new18 ? P(2) : 0;
  const base = new18 ? 3 : 2;
  const nameTab = ver === '1.2' ? t : t + P(base), cuTab = ver === '1.2' ? 0 : t + P(base + 1), fileTab = ver === '1.2' ? 0 : t + P(base + 2), pcTab = ver === '1.2' ? t : t + P(base + 3), fnTab = ver === '1.2' ? t : t + P(base + 4);
  const ft = ver === '1.2' ? t + 8 + ps : fnTab;
  if (new18 && (!text || !p.isExec(text))) text = textSeg?.start ?? 0;
  const q = p.arch.lang ? p.u8(t + 6) : 1, f12 = ver === '1.2' ? t + p.num(ft + n * 2 * ps + ps, 4) : 0;
  const entry = (i: number): number => (new18 ? text + p.num(ft + i * 8, 4) : (() => { const a = ft + i * 2 * ps; return p.ptrs.get(a) ?? p.toOff(p.big(a, ps)); })());
  const off = (i: number): number => (new18 ? p.num(ft + i * 8 + 4, 4) : p.num(ft + i * 2 * ps + ps, ps));
  // Files
  const names = new Map<number, string>(), str = (a: number): string => { let s = names.get(a); if (s === undefined) { s = p.cstr(a, 4096); names.set(a, s); } return s; };
  const first = (o: number): number => { const b = p.read(pcTab + o, 12); if (!b || !o) return -1; const [z] = uv(b, 0); return (z & 1 ? -((z + 1) / 2) : z / 2) - 1; };
  const funcs: GoFunc[] = [], files = new Set<string>();
  let bad = 0;
  for (let i = 0; i < n; i++) {
    const a = entry(i), end = entry(i + 1), fo = (ver === '1.2' ? t : fnTab) + off(i);
    if (!p.isExec(a) && !p.mapped(a)) { if (++bad > 50 && bad > n / 4) return null; continue; }
    const h = fo + (new18 ? 4 : ps);
    const name = str(nameTab + (p.num(h, 4) | 0)), args = p.num(h + 4, 4) | 0, pcfile = p.num(h + 16, 4), pcln = p.num(h + 20, 4);
    let file = '', line = -1;
    const fi = first(pcfile);
    line = first(pcln);
    if (ver === '1.2') { if (fi > 0 && f12) file = str(t + p.num(f12 + fi * 4, 4)); } else if (fi >= 0) { const cu = p.num(h + 28, 4), x = p.num(cuTab + (cu + fi) * 4, 4) >>> 0; if (x !== 0xffffffff) file = str(fileTab + x); }
    if (!name || !/^[\x20-\x7e·∕-\uffff]+$/.test(name)) { if (++bad > 50 && bad > n / 4) return null; continue; }
    files.add(file);
    funcs.push({ addr: a, end: end > a ? end : a, name, file, line: Math.max(0, line), args, pkg: goPackage(name) });
  }
  void q; void v16;
  return funcs.length ? { funcs, files: [...files].filter(Boolean).sort(), tab: ver, text } : null;
}
/** Adds the names to the program before the analysis. */
export function applyGo(p: Program, g: GoInfo): number {
  let n = 0;
  for (const f of g.funcs) { if (!p.isExec(f.addr)) continue; p.addSym({ addr: f.addr, name: f.name, kind: 'func', size: f.end - f.addr, source: 'go' }); p.starts.push({ addr: f.addr, end: f.end, source: 'go' }); n++; }
  return n;
}

/** Go types, from moduledata. */
export class GoTypes {
  readonly p: Program; readonly list: GoType[] = []; readonly itabs: { iface: string; type: string; addr: number; methods: string[] }[] = []; readonly warnings: string[] = [];
  #types = 0; #etypes = 0; #seen = new Map<number, GoType>(); #minor: number; #text: number;
  constructor(p: Program, g: GoInfo) {
    this.p = p;
    this.#minor = Number(g.version.match(/go1\.(\d+)/)?.[1] ?? 20);
    this.#text = g.textStart;
    const md = this.#moduledata(g);
    if (!md) { this.warnings.push('moduledata not found: types not read'); return; }
    const { types, etypes, links, nlinks, itab, nitab } = md;
    this.#types = types; this.#etypes = etypes;
    for (let i = 0; i < Math.min(nlinks, 200_000); i++) { const o = p.i32(links + i * 4); if (o > 0 && types + o < etypes) this.#read(types + o, 0); }
    for (let i = 0; i < Math.min(nitab, 50_000); i++) { const t = this.#P(itab + i * p.psize); if (!p.mapped(t)) break; const it = this.#P(t), ty = this.#P(t + p.psize); const I = this.#read(it, 0), T = this.#read(ty, 0); if (!I || !T) continue; const ms = I.imethods ?? []; this.itabs.push({ iface: I.name, type: T.name, addr: t, methods: ms.map((m, k) => `${m} = ${p.fmt(this.#P(t + p.psize * 2 + 8 + k * p.psize))}`) }); }
    this.list.push(...[...this.#seen.values()].sort((a, b) => a.name.localeCompare(b.name)));
  }
  #P(a: number): number { return this.p.ptr(a); }
  #moduledata(g: GoInfo) {
    const p = this.p, ps = p.psize, tabs = findTab(p);
    for (const s of p.segs) {
      if (s.x || !s.data.length) continue;
      for (let a = s.start; a + ps * 60 < s.start + s.data.length; a += ps) {
        if (!tabs.includes(p.ptr(a))) continue;
        // pcHeader, 5 slices (name, cu, files, pctab, pcln) then ftab, findfunctab, minpc, maxpc…
        const W = (i: number) => this.#P(a + i * ps);
        const min = W(this.#minor >= 16 ? 20 : 11), max = W(this.#minor >= 16 ? 21 : 12);
        if (!p.isExec(min) || max <= min) continue;
        // The position of “types” varies with the version: it is validated by typelinks and the names read.
        for (let k = 28; k < 46; k++) {
          const types = W(k), etypes = W(k + 1);
          if (!p.mapped(types) || p.isExec(types) || etypes - types < 256 || etypes - types > 2 ** 30) continue;
          for (let j = k + 2; j < k + 14; j++) {
            const links = W(j), nlinks = p.num(a + (j + 1) * ps, ps);
            if (nlinks !== p.num(a + (j + 2) * ps, ps) || nlinks < 1 || nlinks > 1 << 20 || !p.mapped(links)) continue;
            let good = 0, n = 0;
            for (let i = 0; i < Math.min(nlinks, 24); i++) { const o = p.i32(links + i * 4); n++; if (o <= 0 || types + o >= etypes) break; this.#types = types; this.#etypes = etypes; const kd = p.u8(types + o + ps * 2 + 7) & 31, nm = this.#name(types + p.i32(types + o + ps * 4 + 8)); if (kd > 0 && kd < KIND.length && nm.name && /^[\x20-\x7e]+$/.test(nm.name)) good++; }
            if (n && good / n > 0.8) return { types, etypes, links, nlinks, itab: W(j + 3), nitab: Math.min(p.num(a + (j + 4) * ps, ps), 100_000) };
          }
        }
      }
    }
    void g;
    return null;
  }
  #name(a: number): { name: string; tag: string; pkg: boolean; embedded: boolean } {
    const b = this.p.read(a, 600);
    if (!b) return { name: '', tag: '', pkg: false, embedded: false };
    let n: number, o: number;
    if (this.#minor >= 17) [n, o] = uv(b, 1); else { n = (b[1] << 8) | b[2]; o = 3; }
    if (n > 500) return { name: '', tag: '', pkg: false, embedded: false };
    const name = Buffer.from(b.subarray(o, o + n)).toString('utf8');
    let tag = '';
    if (b[0] & 2) { let tn: number, to: number; if (this.#minor >= 17) [tn, to] = uv(b, o + n); else { tn = (b[o + n] << 8) | b[o + n + 1]; to = o + n + 2; } tag = Buffer.from(b.subarray(to, Math.min(b.length, to + tn))).toString('utf8'); }
    return { name, tag, pkg: !!(b[0] & 4), embedded: !!(b[0] & 8) };
  }
  #read(a: number, depth: number): GoType | null {
    const p = this.p, ps = p.psize;
    if (a < this.#types || a >= this.#etypes) return null;
    const got = this.#seen.get(a);
    if (got) return got;
    if (depth > 12 || this.#seen.size > 120_000) return null;
    const size = p.num(a, ps), tflag = p.u8(a + ps * 2 + 4), kind = p.u8(a + ps * 2 + 7) & 31, so = p.i32(a + ps * 4 + 8), nm = this.#name(this.#types + so);
    if (!kind || kind >= KIND.length || !nm.name) return null;
    let name = nm.name;
    if (tflag & 2 && name.startsWith('*')) name = name.slice(1);
    const t: GoType = { addr: a, name, kind: KIND[kind], size, pkg: '' };
    this.#seen.set(a, t);
    const body = a + ps * 4 + 16, K = KIND[kind], ref = (x: number) => this.#read(x, depth + 1)?.name ?? '?';
    let after = body;
    if (K === 'ptr' || K === 'slice') { t.elem = ref(this.#P(body)); after = body + ps; }
    else if (K === 'array') { t.elem = `[${p.num(body + ps * 2, ps)}]${ref(this.#P(body))}`; after = body + ps * 3; }
    else if (K === 'chan') { t.elem = ref(this.#P(body)); after = body + ps * 2; }
    else if (K === 'map') { t.elem = `map[${ref(this.#P(body))}]${ref(this.#P(body + ps))}`; after = body + ps * 4 + 8; }
    else if (K === 'struct') {
      const fa = this.#P(body + ps), fn = p.num(body + ps * 2, ps);
      t.fields = [];
      for (let i = 0; i < Math.min(fn, 600); i++) { const q = fa + i * ps * 3, f = this.#name(this.#P(q)), raw = p.num(q + ps * 2, ps); t.fields.push({ name: f.name, type: ref(this.#P(q + ps)), offset: this.#minor >= 19 ? raw : raw / 2 >>> 0, embedded: this.#minor >= 19 ? f.embedded : !!(raw & 1), tag: f.tag }); }
      after = body + ps * 4;
    } else if (K === 'interface') {
      const ma = this.#P(body + ps), mn = p.num(body + ps * 2, ps);
      t.imethods = [];
      for (let i = 0; i < Math.min(mn, 300); i++) t.imethods.push(this.#name(this.#types + p.i32(ma + i * 8)).name);
      after = body + ps * 4;
    } else if (K === 'func') after = body + 8;
    if (tflag & 1) {
      const u = after, pkg = p.i32(u), mc = p.num(u + 4, 2), moff = p.num(u + 8, 4);
      if (pkg) t.pkg = this.#name(this.#types + pkg).name;
      t.methods = [];
      for (let i = 0; i < Math.min(mc, 800); i++) { const q = u + moff + i * 16, fo = p.i32(q + 12); const n = this.#name(this.#types + p.i32(q)).name; if (n) t.methods.push({ name: n, addr: fo > 0 ? this.#text + fo : 0 }); }
    }
    return t;
  }
  text(t: GoType): string {
    const p = this.p, h = `type ${t.name} `;
    const ms = (t.methods ?? []).map((m) => `func (${t.name}) ${m.name}()${m.addr ? ` // ${p.fmt(m.addr)}` : ''}`).join('\n');
    const b = t.kind === 'struct' ? `struct { // ${plural(t.size, 'byte')}\n${t.fields!.map((f) => `\t${f.embedded ? '' : f.name + ' '}${f.type}${f.tag ? ` \`${f.tag}\`` : ''} // +0x${f.offset.toString(16)}`).join('\n')}\n}` : t.kind === 'interface' ? `interface {\n${t.imethods!.map((m) => `\t${m}()`).join('\n')}\n}` : `${t.kind === 'ptr' ? '*' : t.kind === 'slice' ? '[]' : t.kind + ' '}${t.elem ?? ''} // ${plural(t.size, 'byte')}`;
    return h + b + (ms ? '\n' + ms : '');
  }
}
export const isGoSeg = (s: Seg) => /gopclntab/.test(s.name);
