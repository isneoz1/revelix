// Empreintes de fonctions : comparaison de binaires, recherche de similitudes, identification de bibliothèques.
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import type { Analysis, Func } from './analyze.ts';
import { XK } from './analyze.ts';
import type { Program } from './program.ts';
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { stringAt } from './strings.ts';

export interface Feat { f: Func; name: string; named: boolean; exact: string; fuzzy: string; vec: Float32Array; grams: Set<number>; strs: string; nstr: number; imps: string; insns: number; blocks: number; calls: number[] }
const h32 = (s: string): number => { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); } return h >>> 0; };
const auto = (n: string) => /^(sub|thunk_sub|fcn|fun|j_sub|nullsub|loc)_[0-9a-f]+$/i.test(n);

export function features(p: Program, an: Analysis, list = an.list.filter((f) => !f.isImport), progress?: (n: number, t: number) => void): Feat[] {
  const out: Feat[] = [], cpu = p.arch.cpu, x86 = cpu === 'x64' || cpu === 'x86' || cpu === 'x16';
  let iced: any = null, sl: Sleigh | null = null;
  if (x86) iced = createRequire(import.meta.url)('iced-x86'); else sl = Sleigh.get(p.arch.lang);
  let done = 0;
  for (const f of list) {
    const toks: string[] = [], mn: string[] = [];
    for (const b of f.blocks.slice().sort((a, z) => a.start - z.start)) {
      if (x86) {
        const buf = p.read(b.start, Math.min(b.end - b.start, 1 << 20));
        if (!buf) continue;
        const { Decoder, OpKind, Register } = iced, d = new Decoder(cpu === 'x64' ? 64 : cpu === 'x86' ? 32 : 16, buf, 0);
        d.ip = p.va(b.start);
        const i = new iced.Instruction();
        while (d.canDecode) {
          d.decodeOut(i);
          const m = String(i.mnemonic);
          mn.push(m);
          let t = m;
          for (let k = 0; k < i.opCount; k++) {
            const o = i.opKind(k);
            if (o === OpKind.Register) t += ',r' + i.opRegister(k);
            else if (o === OpKind.Memory) { const base = i.memoryBase, idx = i.memoryIndex; let disp = ''; if (base === Register.RIP || base === Register.EIP || (base === Register.None && idx === Register.None)) disp = 'A'; else { const dv = BigInt.asIntN(32, i.memoryDisplacement); disp = dv > 0xffffn || dv < -0xffffn ? 'A' : dv.toString(); } t += `,m${base}:${idx}:${disp}`; }
            else if (o >= OpKind.NearBranch16 && o <= OpKind.FarBranch32) t += ',b';
            else if (o >= OpKind.Immediate8 && o <= OpKind.Immediate32to64) { const v = i.immediate(k); t += v > 0xffffn && v < 0xffffffffffff0000n ? ',i' : `,${v}`; } else t += `,s${o}`;
          }
          toks.push(t);
        }
        i.free(); d.free();
      } else {
        const ctx = sl!.context({ ...p.context, ...(an.isThumb(f.addr) ? { TMode: 1 } : {}) }), fetch = (x: bigint, n: number) => { const o = p.toOff(x); return o < 0 ? null : p.read(o, n); };
        for (let a = b.start, g = 0; a < b.end && g < 50_000; g++) { try { const i = sl!.disasm(p.va(a), fetch, ctx); mn.push(i.mnemonic); toks.push(`${i.mnemonic} ${i.body.replace(/(?:0x)?[0-9a-f]{4,}\b/gi, 'A').replace(/\b(sub|FUN|LAB)_\w+/g, 'A')}`); a += i.len; } catch { break; } }
      }
      toks.push('|');
    }
    const vec = new Float32Array(32);
    for (const m of mn) vec[h32(m) & 31]++;
    let norm = 0;
    for (const v of vec) norm += v * v;
    norm = Math.sqrt(norm) || 1;
    for (let k = 0; k < 32; k++) vec[k] /= norm;
    const grams = new Set<number>();
    for (let k = 0; k + 2 < mn.length && grams.size < 4000; k++) grams.add(h32(`${mn[k]} ${mn[k + 1]} ${mn[k + 2]}`));
    if (mn.length < 3) grams.add(h32(mn.join(' ')));
    const ss = new Set<string>(), im = new Set<string>();
    for (const b of f.blocks) for (const x of an.xrefs.fromRange(b.start, b.end)) { if (x.kind === XK.COND || x.kind === XK.JUMP) continue; const i = p.importAt.get(x.to); if (i) { im.add(i.name); continue; } const g = an.funcs.get(x.to); if (g) { if (g.isImport) im.add(g.name); continue; } if (ss.size < 40) { const s = stringAt(p, x.to, 4); if (s) ss.add(s.text); } }
    const edges = f.blocks.reduce((s, b) => s + b.succ.length, 0);
    const name = an.nameOf(f.addr);
    out.push({ f, name, named: !auto(f.name) && !auto(name), exact: createHash('sha1').update(toks.join(';')).digest('hex').slice(0, 20), fuzzy: createHash('sha1').update(`${f.blocks.length}:${edges}:${[...mn].sort().join()}`).digest('hex').slice(0, 20), vec, grams, strs: [...ss].sort().join('\u0000'), nstr: ss.size, imps: [...im].sort().join(), insns: mn.length, blocks: f.blocks.length, calls: f.calls.map((c) => an.funcs.get(c.target)?.thunk ?? c.target) });
    if (progress && ++done % 500 === 0) progress(done, list.length);
  }
  return out;
}
export function similarity(a: Feat, b: Feat): number {
  if (a.exact === b.exact) return 1;
  let inter = 0;
  const [s, l] = a.grams.size < b.grams.size ? [a.grams, b.grams] : [b.grams, a.grams];
  for (const g of s) if (l.has(g)) inter++;
  const jac = inter / (a.grams.size + b.grams.size - inter || 1);
  const bl = Math.min(a.blocks, b.blocks) / Math.max(a.blocks, b.blocks, 1);
  const st = a.nstr || b.nstr ? (a.strs === b.strs ? 1 : share(a.strs, b.strs)) : 1, im = a.imps === b.imps ? 1 : share(a.imps.replace(/,/g, '\u0000'), b.imps.replace(/,/g, '\u0000'));
  return Math.min(0.999, 0.55 * jac + 0.15 * bl + 0.15 * st + 0.15 * im);
}
const share = (a: string, b: string): number => { const A = new Set(a.split('\u0000').filter(Boolean)), B = new Set(b.split('\u0000').filter(Boolean)); if (!A.size && !B.size) return 1; let n = 0; for (const x of A) if (B.has(x)) n++; return n / (A.size + B.size - n); };
export interface Match { a: Feat; b: Feat; score: number; how: string }
export interface Diff { matches: Match[]; onlyA: Feat[]; onlyB: Feat[] }
/** Apparie les fonctions de deux programmes. */
export function match(A: Feat[], B: Feat[]): Diff {
  const ma = new Map<number, Match>(), mb = new Map<number, Match>(), m: Match[] = [];
  const fa = new Map(A.map((x) => [x.f.addr, x])), fb = new Map(B.map((x) => [x.f.addr, x]));
  const add = (a: Feat, b: Feat, how: string, score = similarity(a, b)) => { if (ma.has(a.f.addr) || mb.has(b.f.addr)) return false; const q = { a, b, score, how }; ma.set(a.f.addr, q); mb.set(b.f.addr, q); m.push(q); return true; };
  const uniq = (key: (x: Feat) => string | null, how: string, min = 0) => { const ia = new Map<string, Feat[]>(), ib = new Map<string, Feat[]>(); for (const x of A) if (!ma.has(x.f.addr)) { const k = key(x); if (k) (ia.get(k) ?? ia.set(k, []).get(k)!).push(x); } for (const x of B) if (!mb.has(x.f.addr)) { const k = key(x); if (k) (ib.get(k) ?? ib.set(k, []).get(k)!).push(x); } for (const [k, l] of ia) { const r = ib.get(k); if (l.length === 1 && r?.length === 1) { const s = similarity(l[0], r[0]); if (s >= min) add(l[0], r[0], how, s); } } };
  uniq((x) => (x.named ? x.name : null), 'nom');
  uniq((x) => (x.insns >= 4 ? x.exact : null), 'code identique');
  uniq((x) => (x.nstr >= 1 && x.strs.length >= 6 ? x.strs + '|' + x.imps : null), 'chaînes et imports', 0.3);
  uniq((x) => (x.insns >= 8 ? x.fuzzy : null), 'forme', 0.5);
  // Propagation par le graphe d'appels
  const prop = () => { let n = 0; for (const q of m.slice()) { const ca = q.a.calls.filter((c) => fa.has(c)), cb = q.b.calls.filter((c) => fb.has(c)); if (ca.length !== cb.length) continue; for (let i = 0; i < ca.length; i++) { const x = fa.get(ca[i])!, y = fb.get(cb[i])!; if (ma.has(x.f.addr) || mb.has(y.f.addr)) continue; const s = similarity(x, y); if (s >= 0.55 || (s >= 0.3 && q.score > 0.9)) { if (add(x, y, 'graphe d’appels', s)) n++; } } } return n; };
  for (let g = 0; g < 12 && prop(); g++);
  uniq((x) => (x.nstr >= 1 && x.strs.length >= 6 ? x.strs : null), 'chaînes', 0.3);
  // Rapprochement restant : taille proche et vecteur voisin
  const restB = B.filter((x) => !mb.has(x.f.addr)).sort((x, y) => x.insns - y.insns);
  const cand: Match[] = [];
  for (const a of A) {
    if (ma.has(a.f.addr) || a.insns < 6) continue;
    let lo = 0, hi = restB.length;
    while (lo < hi) { const k = (lo + hi) >> 1; if (restB[k].insns < a.insns * 0.6) lo = k + 1; else hi = k; }
    for (let k = lo, n = 0; k < restB.length && restB[k].insns <= a.insns * 1.7 + 4 && n < 600; k++, n++) { const b = restB[k]; let dot = 0; for (let z = 0; z < 32; z++) dot += a.vec[z] * b.vec[z]; if (dot < 0.9) continue; const s = similarity(a, b); if (s >= 0.62) cand.push({ a, b, score: s, how: 'similarité' }); }
  }
  cand.sort((x, y) => y.score - x.score);
  for (const c of cand) add(c.a, c.b, c.how, c.score);
  for (let g = 0; g < 4 && prop(); g++);
  // Fonctions identiques non uniques : par ordre d'adresse
  const ea = new Map<string, Feat[]>(), eb = new Map<string, Feat[]>();
  for (const x of A) if (!ma.has(x.f.addr)) (ea.get(x.exact) ?? ea.set(x.exact, []).get(x.exact)!).push(x);
  for (const x of B) if (!mb.has(x.f.addr)) (eb.get(x.exact) ?? eb.set(x.exact, []).get(x.exact)!).push(x);
  for (const [k, l] of ea) { const r = eb.get(k) ?? []; for (let i = 0; i < Math.min(l.length, r.length); i++) add(l[i], r[i], 'code identique (ordre)', 1); }
  return { matches: m, onlyA: A.filter((x) => !ma.has(x.f.addr)), onlyB: B.filter((x) => !mb.has(x.f.addr)) };
}
/** Différences ligne à ligne (Myers). */
export function textDiff(a: string[], b: string[], ctx = 3): string {
  const n = a.length, m = b.length;
  if (n * m > 60_000_000) return '(textes trop longs pour un diff ligne à ligne)';
  const max = n + m, v = new Int32Array(2 * max + 2), trace: Int32Array[] = [];
  let found = -1;
  for (let d = 0; d <= max; d++) {
    trace.push(v.slice());
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[max + k - 1] < v[max + k + 1]) ? v[max + k + 1] : v[max + k - 1] + 1, y = x - k;
      while (x < n && y < m && a[x] === b[y]) { x++; y++; }
      v[max + k] = x;
      if (x >= n && y >= m) { found = d; break; }
    }
    if (found >= 0) break;
    if (d > 4000) return '(différences trop nombreuses)';
  }
  const ops: { t: ' ' | '-' | '+'; s: string; ia: number; ib: number }[] = [];
  let x = n, y = m;
  for (let d = found; d > 0; d--) { const w = trace[d], k = x - y, pk = k === -d || (k !== d && w[max + k - 1] < w[max + k + 1]) ? k + 1 : k - 1, px = w[max + pk], py = px - pk; while (x > px && y > py) { x--; y--; ops.push({ t: ' ', s: a[x], ia: x, ib: y }); } if (x === px) { y--; ops.push({ t: '+', s: b[y], ia: x, ib: y }); } else { x--; ops.push({ t: '-', s: a[x], ia: x, ib: y }); } }
  while (x > 0 && y > 0) { x--; y--; ops.push({ t: ' ', s: a[x], ia: x, ib: y }); }
  ops.reverse();
  const keep = new Array(ops.length).fill(false);
  ops.forEach((o, i) => { if (o.t !== ' ') for (let k = Math.max(0, i - ctx); k <= Math.min(ops.length - 1, i + ctx); k++) keep[k] = true; });
  const out: string[] = [];
  ops.forEach((o, i) => { if (!keep[i]) return; if (i && !keep[i - 1]) out.push(`@@ -${o.ia + 1} +${o.ib + 1} @@`); out.push(o.t + o.s); });
  return out.join('\n') || '(identiques)';
}
