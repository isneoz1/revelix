// Récupération des aiguillages par exécution partielle du p-code : aucun motif propre à un compilateur
// ou à un processeur. On suit le chemin menant au saut, on cherche la valeur inconnue dont dépend la
// cible, puis on rejoue le chemin pour chaque valeur : les comparaisons rencontrées donnent la borne.
import type { Sleigh, Lifted, Varnode, PcodeOp } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import type { Program } from './program.ts';

export interface RegRef { space: number; off: number; size: number }
export interface SwitchQuery {
  prog: Program; sl: Sleigh;
  /** Adresses du chemin, la dernière étant celle du saut indirect. */
  path: number[];
  /** Traduction d'une instruction (avec cache). */
  lift(a: number): Lifted | null;
  /** Valeurs connues à l'entrée de la fonction (TOC, gp, t9…). */
  init: { reg: RegRef; val: bigint }[];
  sp: RegRef | null;
  /** Registres conservés par les appels. */
  keep: RegRef[];
  max: number;
  ok(t: number): boolean;
  /** Plusieurs chemins mènent-ils à cette adresse ? Ce qui précède ne vaut alors que pour l'un d'eux. */
  join(a: number): boolean;
}
/** `bounded` : borne prouvée par une comparaison ou un masque ; sinon la liste s'arrête à la première cible impossible. */
export interface SwitchResult { targets: number[]; table?: number; esz?: number; bounded: boolean }

/** Valeur : connue (v), inconnue dépendant d'une feuille (d), avec part constante ressemblant à une table (b). */
interface V { v?: bigint; d: number; b?: number }
interface Mem { n: number; v?: bigint; d: number }
const MANY = 255;
const MASK = Array.from({ length: 65 }, (_, n) => (1n << BigInt(n * 8)) - 1n);
const M = (n: number) => MASK[n] ?? (1n << BigInt(n * 8)) - 1n;
const sx = (v: bigint, n: number) => BigInt.asIntN(n * 8, v);
/** Sections où une table de sauts ne peut pas se trouver (une image basée à 0 y fait tomber les petits décalages). */
const NOT_TABLE = /^(HEADER|LOAD_0|\.(dynsym|dynstr|gnu\.|hash|rela?\b|rel\.|note|interp|eh_frame|ARM\.ex|shstr|comment|dynamic|init_array|fini_array|tdata|tbss|bss|idata|reloc|pdata|xdata))/;
const join2 = (a: number, b: number) => (!a ? b : !b || a === b ? a : MANY);
class Out extends Error {}
const OUT = new Out('hors du chemin');
/** Clés des valeurs inconnues : instruction, opération, nature. */
const K_LOAD = 4, K_OTHER = 5, K_PHI = 6, K_CUT = 7;

interface State { by: Uint8Array; kn: Uint8Array; tn: Uint8Array; bs: Float64Array; mem: Map<number, Mem | null>; base: Map<number, Mem | null>[] }
/** Copie légère : les écritures mémoire suivantes vont dans une couche propre. */
const clone = (s: State): State => ({ by: s.by.slice(), kn: s.kn.slice(), tn: s.tn.slice(), bs: s.bs.slice(), mem: new Map(), base: s.mem.size ? [s.mem, ...s.base] : s.base });

/** Chemin traduit, avec la numérotation compacte des registres qu'il utilise. */
class Path {
  q: SwitchQuery; lifts: (Lifted | null)[]; be: boolean; regSpace: number; uniqSpace: number; slots = new Map<number, number>(); size = 0;
  constructor(q: SwitchQuery) {
    this.q = q; this.be = q.sl.bigEndian; this.regSpace = q.sl.registerSpace; this.uniqSpace = q.sl.uniqueSpace;
    this.lifts = q.path.map((a) => q.lift(a));
    const see = (v?: { space: number; off: number | bigint; size: number } | null) => { if (v && v.space === this.regSpace && v.size <= 8) for (let o = Number(v.off) >> 3; o <= (Number(v.off) + v.size - 1) >> 3; o++) if (!this.slots.has(o)) this.slots.set(o, this.slots.size * 8); };
    for (const l of this.lifts) if (l) for (const o of l.ops) { see(o.out); for (const v of o.in) see(v); }
    see(q.sp);
    for (const i of q.init) see(i.reg);
    for (const t of q.sl.tracked) see(q.sl.registers.get(t.reg));
    this.size = this.slots.size * 8;
  }
  /** Position compacte d'un registre, −1 s'il n'est pas suivi. */
  at(off: number, n: number): number { const g = this.slots.get(off >> 3); return g === undefined || (off & 7) + n > 8 ? -1 : g + (off & 7); }
}

class Run {
  p: Path; q: SwitchQuery; st!: State; leaves: { key: number; at: number; size: number; kind: string }[] = []; leafAt = new Map<number, number>();
  forced = -1; forcedVal = 0n; checked = false; loads: { at: number; n: number }[] = []; target: V | null = null;
  consts = new Set<bigint>(); cuts: { key: number; at: number; size: number; bound: number }[] = []; conds: { i: number; d: number }[] = [];
  cur = 0; tabLoads = 0; uniq = new Map<number, { n: number; r: V }>();
  strictFrom = 0; collect = false; stopAt = -1;
  constructor(p: Path, strictFrom: number) { this.p = p; this.q = p.q; this.strictFrom = strictFrom; }
  fresh(): State {
    const n = this.p.size, s: State = { by: new Uint8Array(n), kn: new Uint8Array(n), tn: new Uint8Array(n), bs: new Float64Array(n >> 2).fill(NaN), mem: new Map(), base: [] };
    this.st = s;
    for (const t of this.q.sl.tracked) { const r = this.q.sl.registers.get(t.reg); if (r && r.space === this.p.regSpace) this.setReg(r.off, r.size, { v: t.val, d: 0 }); }
    for (const i of this.q.init) if (i.reg.space === this.p.regSpace) this.setReg(i.reg.off, i.reg.size, { v: i.val & M(i.reg.size), d: 0 });
    const sp = this.q.sp;
    if (sp && sp.space === this.p.regSpace) this.setReg(sp.off, sp.size, { v: (sp.size >= 8 ? 0x7fff_0000_0000n : sp.size === 4 ? 0x7ffe_0000n : 0x7000n) & M(sp.size), d: 0 });
    return s;
  }
  // ---------- Registres ----------
  setReg(off: number, n: number, x: V) {
    const s = this.st, o = this.p.at(off, n);
    if (o < 0) { for (let g = off >> 3; g <= (off + n - 1) >> 3; g++) { const k = this.p.slots.get(g); if (k !== undefined) { s.kn.fill(0, k, k + 8); s.tn.fill(0, k, k + 8); s.bs[k >> 2] = s.bs[(k >> 2) + 1] = NaN; } } return; }
    if (x.v === undefined) { for (let i = o; i < o + n; i++) { s.kn[i] = 0; s.by[i] = 0; s.tn[i] = x.d; } }
    else if (n <= 4) { let v = Number(x.v & 0xffffffffn); if (this.p.be) for (let i = o + n - 1; i >= o; i--) { s.by[i] = v & 255; v >>>= 8; s.kn[i] = 1; s.tn[i] = x.d; } else for (let i = o; i < o + n; i++) { s.by[i] = v & 255; v >>>= 8; s.kn[i] = 1; s.tn[i] = x.d; } }
    else { let v = x.v; for (let i = 0; i < n; i++) { const k = this.p.be ? o + n - 1 - i : o + i; s.by[k] = Number(v & 0xffn); v >>= 8n; s.kn[k] = 1; s.tn[k] = x.d; } }
    s.bs[o >> 2] = n >= 2 && x.b !== undefined ? x.b : NaN;
  }
  getReg(off: number, n: number, key: number): V {
    const s = this.st, o = this.p.at(off, n);
    if (o < 0) return { d: MANY };
    let any = 0, untainted = 0, t = 0;
    for (let i = o; i < o + n; i++) { if (s.kn[i]) any++; else if (!s.tn[i]) untainted++; if (s.tn[i] && s.tn[i] !== t) t = t ? MANY : s.tn[i]; }
    const bb = s.bs[o >> 2], base = bb === bb ? bb : undefined;
    if (any === n) {
      if (n <= 4) { let v = 0; if (this.p.be) for (let i = o; i < o + n; i++) v = v * 256 + s.by[i]; else for (let i = o + n - 1; i >= o; i--) v = v * 256 + s.by[i]; return { v: BigInt(v), d: t, b: base }; }
      let lo = 0, hi = 0;
      if (this.p.be) { for (let i = o; i < o + n - 4; i++) hi = hi * 256 + s.by[i]; for (let i = o + n - 4; i < o + n; i++) lo = lo * 256 + s.by[i]; }
      else { for (let i = o + n - 1; i >= o + 4; i--) hi = hi * 256 + s.by[i]; for (let i = o + 3; i >= o; i--) lo = lo * 256 + s.by[i]; }
      return { v: (BigInt(hi) << 32n) | BigInt(lo), d: t, b: base };
    }
    if (untainted === n || (untainted && !any && !t)) { const x = this.leaf(key, n, 'reg'); this.setReg(off, n, x); return x; }
    if (untainted && any && this.forced >= 0 && t && t !== MANY) {
      // Le reste d'un registre dont seule une partie est l'index : nul
      for (let i = o; i < o + n; i++) if (!s.kn[i] && !s.tn[i]) { s.kn[i] = 1; s.by[i] = 0; s.tn[i] = t; }
      return this.getReg(off, n, key);
    }
    if (untainted) for (let i = o; i < o + n; i++) if (!s.kn[i] && !s.tn[i]) s.tn[i] = t || MANY;
    return { d: t || MANY, b: base };
  }
  leaf(key: number, size: number, kind: string): V {
    let id = this.leafAt.get(key);
    if (this.forced === key) return { v: this.forcedVal & M(size), d: id ?? 1 };
    if (id === undefined) { id = Math.min(MANY - 1, this.leaves.length + 1); this.leafAt.set(key, id); this.leaves.push({ key, at: this.cur, size, kind }); }
    return { d: id };
  }
  get(v: Varnode, key: number): V {
    if (v.space === 0) return { v: BigInt.asUintN(v.size * 8, v.off), d: 0 };
    const off = Number(v.off);
    if (v.space === this.p.uniqSpace) {
      const u = this.uniq.get(off);
      if (u && u.n === v.size) return u.r;
      if (u && u.n > v.size) return u.r.v !== undefined ? { v: (this.p.be ? u.r.v >> BigInt((u.n - v.size) * 8) : u.r.v) & M(v.size), d: u.r.d } : { d: u.r.d };
      for (const [o, w] of this.uniq) if (o <= off && off + v.size <= o + w.n) return w.r.v !== undefined ? { v: (w.r.v >> BigInt(8 * (this.p.be ? o + w.n - off - v.size : off - o))) & M(v.size), d: w.r.d } : { d: w.r.d };
      return { d: MANY };
    }
    if (v.space === this.p.regSpace) return this.getReg(off, v.size, key);
    return this.load(this.q.prog.toOff(v.off), v.size, key, 0);
  }
  set(v: Varnode, x: V) {
    if (v.space === this.p.uniqSpace) this.uniq.set(Number(v.off), { n: v.size, r: x });
    else if (v.space === this.p.regSpace) this.setReg(Number(v.off), v.size, x);
    else if (v.space) this.st.mem.set(this.q.prog.toOff(v.off), { n: v.size, v: x.v, d: x.d });
  }
  // ---------- Mémoire ----------
  #mem(a: number): Mem | undefined { const s = this.st; let m = s.mem.get(a); if (m !== undefined) return m ?? undefined; for (const b of s.base) { m = b.get(a); if (m !== undefined) return m ?? undefined; } return undefined; }
  load(a: number, n: number, key: number, d: number): V {
    const p = this.q.prog, m = this.#mem(a);
    if (m && m.n === n) return { v: m.v, d: join2(m.d, d) };
    if (m && m.n > n) return { v: m.v === undefined ? undefined : (this.p.be ? m.v >> BigInt((m.n - n) * 8) : m.v) & M(n), d: join2(m.d, d) };
    const s = p.seg(a);
    if (d && s && NOT_TABLE.test(s.name)) return this.leaf(key, n, 'mem');
    if (s && p.initialized(a) && (!s.w || p.ptrs.has(a) || (s.x && d) || /relro|\.got|data\.rel\.ro|__const|DATA_CONST/.test(s.name))) {
      if (d) { this.loads.push({ at: a, n }); this.tabLoads++; }
      if (p.importAt.has(a)) return this.leaf(key, n, 'import');
      const t = n === p.psize ? p.ptrs.get(a) : undefined;
      return { v: t !== undefined ? p.va(t) & M(n) : p.big(a, n), d };
    }
    return this.leaf(key, n, 'mem');
  }
  store(a: number, n: number, x: V) {
    const s = this.st;
    for (const m of [s.mem, ...s.base]) for (const [o, e] of m) if (e && o < a + n && a < o + e.n && o !== a) s.mem.set(o, null);
    s.mem.set(a, { n, v: x.v, d: x.d });
  }
  /** Oublie les petites constantes : elles ne valent que pour ce chemin. */
  strict() {
    const s = this.st, n = this.q.prog.psize, sp = this.q.sp;
    for (const [g, k] of this.p.slots) for (let o = k; o + n <= k + 8; o += n) {
      let all = true;
      for (let i = o; i < o + n; i++) if (!s.kn[i]) { all = false; break; }
      if (!all) continue;
      const off = g * 8 + (o - k);
      if ((sp && off === sp.off) || this.q.init.some((i) => i.reg.off === off)) continue;
      const x = this.getReg(off, n, 0);
      if (x.v !== undefined && !this.addressLike(x.v)) this.setReg(off, n, { d: 0 });
    }
    for (const m of [s.mem, ...s.base]) for (const [o, e] of m) if (e && e.v !== undefined && !this.addressLike(e.v) && this.#mem(o) === e) s.mem.set(o, null);
  }
  tableZone(a: number): boolean { const g = this.q.prog.seg(a); return !!g && !NOT_TABLE.test(g.name); }
  addressLike(v: bigint): boolean {
    const p = this.q.prog;
    if (v < 0x1000n) return false;
    const o = p.toOff(v);
    if (o > 0xfff && (p.mapped(o) || p.mapped(o + 0x8000))) return true;
    if (!this.q.sp) return false;
    const sp = this.q.sp.size >= 8 ? 0x7fff_0000_0000n : 0x7ffe_0000n, df = v > sp ? v - sp : sp - v;
    return df < 0x100000n;
  }

  // ---------- Exécution ----------
  /** Rejoue le chemin à partir d'une instruction. Lève OUT si une condition contredit le chemin. */
  exec(from: number, snap: State | null) {
    const q = this.q, p = q.prog, path = q.path;
    this.st = snap ? clone(snap) : this.fresh();
    this.target = null;
    let skipUntil = -1;
    for (let i = from; i < path.length; i++) {
      this.cur = i;
      const a = path[i], l = this.p.lifts[i];
      if (i === this.strictFrom && i > 0) this.strict();
      if (i === this.stopAt) return;
      if (a < skipUntil && a > path[i - 1]) continue; // emplacement de délai déjà exécuté
      if (!l) throw OUT;
      if (l.delay) skipUntil = a + l.len;
      this.uniq.clear();
      const next = path[i + 1], last = i === path.length - 1, ops = l.ops, end = a + l.len;
      let unsure = -1, sp0: V | null = null;
      for (let k = 0; k < ops.length; k++) {
        const o = ops[k], K = (i * 4096 + k) * 16;
        switch (o.op) {
          case OP.BRANCH:
            if (o.in[0].space === 0) { const rel = Number(BigInt.asIntN(32, o.in[0].off)); if (rel > 0) k += rel - 1; else k = ops.length; }
            else if (!last && p.toOff(o.in[0].off) !== next && k < ops.length - 1) k = ops.length;
            break;
          case OP.CBRANCH: {
            const c = this.get(o.in[1], K + 1), known = c.v !== undefined, taken = known && c.v !== 0n;
            if (!known && this.collect && c.d && c.d !== MANY) this.conds.push({ i, d: c.d });
            const tested = known && c.d !== 0 && c.d !== MANY && this.forced >= 0 && i >= this.strictFrom;
            if (o.in[0].space === 0) {
              const rel = Number(BigInt.asIntN(32, o.in[0].off));
              if (!known && rel > 0) unsure = Math.max(unsure, k + rel);
              if (tested && last) this.checked = true;
              if (taken) { if (rel > 0) k += rel - 1; else k = ops.length; }
              break;
            }
            const t = p.toOff(o.in[0].off);
            if (t === end) { if (!known) unsure = ops.length; if (tested && last) this.checked = true; if (taken) { if (last) throw OUT; k = ops.length; } break; }
            if (tested && (last || t === next || next === end)) this.checked = true;
            if (last) { if (taken) throw OUT; break; }
            if (known && i >= this.strictFrom && taken !== (t === next) && (t === next || next === end)) throw OUT;
            if (t === next && (!known || taken)) k = ops.length;
            break;
          }
          case OP.BRANCHIND: if (last) { this.target = this.get(o.in[0], K); return; } k = ops.length; break;
          case OP.CALL: case OP.CALLIND:
            if (o.op === OP.CALLIND) { if (last) { this.target = this.get(o.in[0], K); return; } }
            else { const t = p.toOff(o.in[0].off); if (t === end) break; /* « call suivant » : lecture du compteur ordinal */ if (p.arch.cpu === 'x86' && this.#thunkPc(t, end)) break; }
            sp0 = q.sp ? this.#spBefore(l, k) : null;
            this.#call();
            if (q.sp && sp0) this.setReg(q.sp.off, q.sp.size, sp0);
            break;
          case OP.RETURN: if (last) { this.target = this.get(o.in[0], K); return; } k = ops.length; break;
          case OP.STORE: { const at = this.get(o.in[1], K + 1), x = this.get(o.in[2], K + 2); if (at.v !== undefined) this.store(p.toOff(at.v), o.in[2].size, x); break; }
          case OP.LOAD: {
            const at = this.get(o.in[1], K + 1), n = o.out!.size;
            let r: V;
            if (at.v !== undefined) r = this.load(p.toOff(at.v), n, K + K_LOAD, at.d);
            else if (at.d && at.d !== MANY && at.b !== undefined) { r = { d: at.d }; this.tabLoads++; }
            else r = this.leaf(K + K_LOAD, n, 'mem');
            this.set(o.out!, k < unsure ? this.leaf(K + K_PHI, n, 'phi') : this.#cut(r, K, n));
            break;
          }
          case OP.CALLOTHER: if (o.out) this.set(o.out, o.in.length >= 2 ? { d: this.get(o.in[o.in.length - 1], K + 3).d } : this.leaf(K + K_OTHER, o.out.size, 'op')); break;
          default: if (o.out) { const r = this.#op(o, K); this.set(o.out, k < unsure ? this.leaf(K + K_PHI, o.out.size, 'phi') : this.#cut(r, K, o.out.size, o)); }
        }
      }
    }
    throw OUT;
  }
  /** Pile avant l'instruction d'appel : sur x86, l'adresse de retour vient d'être empilée. */
  #spBefore(l: Lifted, k: number): V {
    const sp = this.q.sp!, v = this.getReg(sp.off, sp.size, 0);
    if (v.v === undefined) return v;
    for (let i = 0; i < k; i++) { const o = l.ops[i]; if (o.out && o.out.space === this.p.regSpace && Number(o.out.off) === sp.off && o.op === OP.INT_SUB && o.in[1].space === 0) return { v: (v.v + o.in[1].off) & M(sp.size), d: v.d }; }
    return v;
  }
  /** __x86.get_pc_thunk.* : mov reg, [esp] ; ret */
  #thunkPc(t: number, next: number): boolean {
    const b = this.q.prog.read(t, 4);
    if (!b || b[0] !== 0x8b || (b[1] & 0xc7) !== 4 || b[2] !== 0x24 || b[3] !== 0xc3) return false;
    const r = this.q.sl.registers.get(['EAX', 'ECX', 'EDX', 'EBX', 'ESP', 'EBP', 'ESI', 'EDI'][(b[1] >> 3) & 7]), sp = this.q.sp;
    if (!r) return false;
    if (sp) { const v = this.getReg(sp.off, sp.size, 0); if (v.v !== undefined) this.setReg(sp.off, sp.size, { v: (v.v + 4n) & M(4), d: v.d }); }
    this.setReg(r.off, r.size, { v: this.q.prog.va(next), d: 0 });
    return true;
  }
  #call() {
    const s = this.st, keep = new Set<number>();
    for (const r of [...this.q.keep, ...(this.q.sp ? [this.q.sp] : []), ...this.q.init.map((x) => x.reg)]) { if (r.space !== this.p.regSpace) continue; const o = this.p.at(r.off, r.size); if (o >= 0) for (let i = 0; i < r.size; i++) keep.add(o + i); }
    for (let i = 0; i < s.kn.length; i++) if (!keep.has(i)) { s.kn[i] = 0; s.tn[i] = 0; s.by[i] = 0; if (!(i & 3)) s.bs[i >> 2] = NaN; }
  }
  /** Point de coupe : valeur intermédiaire pouvant tenir lieu d'index. */
  #cut(x: V, K: number, n: number, o?: PcodeOp): V {
    const key = K + K_CUT;
    if (this.forced === key) return { v: this.forcedVal & M(n), d: this.leafAt.get(key) ?? 1 };
    if (this.collect && x.d && x.d !== MANY && x.v === undefined && this.cur >= this.strictFrom) {
      let bound = 0;
      if (o) {
        const c = o.in.find((z) => z.space === 0);
        if (c && o.op === OP.INT_AND && c.off < 1024n && ((c.off + 1n) & c.off) === 0n) bound = Number(c.off) + 1;
        if (c && o.op === OP.INT_RIGHT && BigInt(n * 8) - c.off < 11n) bound = 2 ** (n * 8 - Number(c.off));
      }
      if (bound || (o && n > 1 && n <= 8)) this.cuts.push({ key, at: this.cur, size: n, bound });
    }
    return x;
  }
  /** Constantes opposées à l'index : l'intervalle utile commence à l'une d'elles. */
  #note(op: number, c: bigint, n: number) {
    const m = M(n);
    switch (op) {
      case OP.INT_ADD: this.consts.add(-c & m); break;
      case OP.INT_XOR: this.consts.add(c); break;
      case OP.INT_SUB: case OP.INT_LESS: case OP.INT_LESSEQUAL: case OP.INT_SLESS: case OP.INT_SLESSEQUAL: case OP.INT_EQUAL: case OP.INT_NOTEQUAL: this.consts.add(c); this.consts.add((c + 1n) & m); break;
    }
  }
  /** Part constante d'une somme, si elle ressemble à l'adresse d'une table. */
  #base(o: PcodeOp, a: V, b: V | undefined, n: number): number | undefined {
    const p = this.q.prog;
    const at = (z: V, w: V) => (z.v !== undefined && w.v === undefined && n === p.psize ? (z.v > 0xfffn && this.tableZone(p.toOff(z.v)) ? p.toOff(z.v) : w.b !== undefined ? w.b + Number(sx(z.v, n)) : undefined) : undefined);
    switch (o.op) {
      case OP.INT_ADD: { if (!b) return undefined; const t = at(a, b) ?? at(b, a); return t !== undefined ? t : a.v === undefined && b.v === undefined ? a.b ?? b.b : undefined; }
      case OP.INT_SUB: return b && a.b !== undefined && b.v !== undefined ? a.b - Number(b.v) : undefined;
      case OP.COPY: case OP.INT_ZEXT: case OP.INT_SEXT: case OP.INT_AND: case OP.SUBPIECE: return a.b;
    }
    return undefined;
  }
  #op(o: PcodeOp, K: number): V {
    const n = o.out!.size, a = this.get(o.in[0], K), b = o.in.length > 1 ? this.get(o.in[1], K + 1) : undefined, d = b ? join2(a.d, b.d) : a.d, m = M(n), is = o.in[0].size, x = a.v, y = b?.v;
    if (x === undefined || (b && y === undefined)) {
      if (this.collect && d && d !== MANY && b && this.cur >= this.strictFrom) { const c = x ?? y; if (c !== undefined) this.#note(o.op, c, is); }
      // Résultats connus malgré une entrée inconnue
      if ((o.op === OP.INT_AND || o.op === OP.INT_MULT) && (x === 0n || y === 0n)) return { v: 0n, d: 0 };
      if ((o.op === OP.INT_XOR || o.op === OP.INT_SUB) && o.in[0].space === o.in[1]?.space && o.in[0].off === o.in[1].off) return { v: 0n, d: 0 };
      if (o.op === OP.BOOL_AND && (x === 0n || y === 0n)) return { v: 0n, d: 0 };
      if (o.op === OP.BOOL_OR && (x === 1n || y === 1n)) return { v: 1n, d: 0 };
      return { d, b: this.#base(o, a, b, n) };
    }
    const bo = (t: boolean): V => ({ v: t ? 1n : 0n, d }), u = (v: bigint): V => ({ v: v & m, d }), Y = y!;
    switch (o.op) {
      case OP.COPY: case OP.CAST: case OP.INT_ZEXT: return u(x);
      case OP.INT_SEXT: return u(sx(x, is));
      case OP.INT_ADD: return u(x + Y);
      case OP.INT_SUB: return u(x - Y);
      case OP.INT_2COMP: return u(-x);
      case OP.INT_NEGATE: return u(~x);
      case OP.INT_XOR: return u(x ^ Y);
      case OP.INT_AND: return u(x & Y);
      case OP.INT_OR: return u(x | Y);
      case OP.INT_LEFT: return Y >= BigInt(n * 8) ? u(0n) : u(x << Y);
      case OP.INT_RIGHT: return Y >= BigInt(is * 8) ? u(0n) : u(x >> Y);
      case OP.INT_SRIGHT: return u(sx(x, is) >> (Y >= BigInt(is * 8) ? BigInt(is * 8 - 1) : Y));
      case OP.INT_MULT: return u(x * Y);
      case OP.INT_DIV: return Y ? u(x / Y) : { d };
      case OP.INT_REM: return Y ? u(x % Y) : { d };
      case OP.INT_SDIV: return Y ? u(sx(x, is) / sx(Y, is)) : { d };
      case OP.INT_SREM: return Y ? u(sx(x, is) % sx(Y, is)) : { d };
      case OP.INT_EQUAL: return bo(x === Y);
      case OP.INT_NOTEQUAL: return bo(x !== Y);
      case OP.INT_LESS: return bo(x < Y);
      case OP.INT_LESSEQUAL: return bo(x <= Y);
      case OP.INT_SLESS: return bo(sx(x, is) < sx(Y, is));
      case OP.INT_SLESSEQUAL: return bo(sx(x, is) <= sx(Y, is));
      case OP.INT_CARRY: return bo(x + Y > M(is));
      case OP.INT_SCARRY: { const r = sx(x, is) + sx(Y, is); return bo(r !== sx(r & M(is), is)); }
      case OP.INT_SBORROW: { const r = sx(x, is) - sx(Y, is); return bo(r !== sx(r & M(is), is)); }
      case OP.BOOL_NEGATE: return bo(x === 0n);
      case OP.BOOL_XOR: return bo(x !== Y);
      case OP.BOOL_AND: return bo(x !== 0n && Y !== 0n);
      case OP.BOOL_OR: return bo(x !== 0n || Y !== 0n);
      case OP.PIECE: return u((x << BigInt(o.in[1].size * 8)) | Y);
      case OP.SUBPIECE: return u(x >> (Y * 8n));
      case OP.POPCOUNT: { let c = 0n; for (let v = x; v; v >>= 1n) c += v & 1n; return u(c); }
      case OP.LZCOUNT: { let c = BigInt(is * 8); for (let v = x; v; v >>= 1n) c--; return u(c); }
      default: return { d };
    }
  }
}

/** Cherche les cibles d'un saut indirect. `null` si la structure n'est pas celle d'une table. */
export function recoverSwitch(q: SwitchQuery): SwitchResult | null {
  if (q.path.length > 1500) q = { ...q, path: q.path.slice(-1500) };
  const p = q.prog, path = new Path(q), n = q.path.length;
  // Découpage du chemin en blocs
  const starts = [0];
  for (let i = 0; i + 1 < n; i++) { const l = path.lifts[i]; if (!l) continue; const end = q.path[i] + l.len; if (q.path[i + 1] !== end || l.ops.some((o) => o.op === OP.CBRANCH && o.in[0].space !== 0 && p.toOff(o.in[0].off) !== end)) starts.push(i + 1); }
  let reach = 1;
  while (reach < starts.length && !q.join(q.path[starts[starts.length - reach]])) reach++;
  const tried = new Set<number>(), shared = { tables: false, fixe: false };
  let free: SwitchResult | null = null;
  for (const k of [2, 3, 1, 4, 6, reach]) {
    if (k > reach) continue;
    const from = starts[Math.max(0, starts.length - k)];
    if (tried.has(from)) continue;
    tried.add(from);
    const r = attempt(path, from, shared, !!free);
    if (r?.bounded) return r;
    if (!shared.tables && !shared.fixe) return null; // aucune lecture de table sur ce chemin
    if (r) free = r;
  }
  return free;
}

type One = { t: number; v: bigint; checked: boolean; loads: { at: number; n: number }[] };
function attempt(path: Path, from: number, shared: { tables: boolean; fixe: boolean }, noFree: boolean): SwitchResult | null {
  const q = path.q, p = q.prog, run = new Run(path, from);
  run.collect = true;
  try { run.exec(0, null); } catch (e) { shared.tables ||= run.tabLoads > 0; if (e instanceof Out) return null; throw e; }
  shared.tables ||= run.tabLoads > 0;
  const t = run.target as V | null;
  if (t?.v !== undefined) shared.fixe = true;
  if (!t || t.v !== undefined || !t.d || t.d === MANY) return null;
  const leaf = run.leaves[t.d - 1];
  if (!leaf || leaf.kind === 'import') return null;
  run.collect = false;
  const snaps = new Map<number, State>();
  /** État juste avant l'instruction où naît l'index. */
  const snapAt = (i: number): State | null => {
    let z = snaps.get(i);
    if (!z && i > 0) { run.forced = -1; run.stopAt = i; try { run.exec(0, null); } catch { /* chemin contredit */ } run.stopAt = -1; z = clone(run.st); snaps.set(i, z); }
    return z ?? null;
  };
  const one = (key: number, at: number, snap: State | null, v: bigint): One | null => {
    run.forced = key; run.forcedVal = v; run.checked = false; run.loads = [];
    if (!run.leafAt.has(key)) run.leafAt.set(key, 1);
    try { run.exec(at, snap); } catch (e) { if (e instanceof Out) return { t: -1, v: 0n, checked: run.checked, loads: [] }; throw e; }
    const r = run.target as V | null;
    if (!r || r.v === undefined) return null;
    let to = p.toOff(r.v);
    if (p.arch.cpu === 'arm' && to % 2) to -= 1;
    return { t: to, v: r.v, checked: run.checked, loads: run.loads };
  };
  const table = (l: { at: number; n: number }[][]) => { const u = [...new Set(l.map((x) => x.at(-1)?.at ?? -1))].filter((x) => x >= 0).sort((x, y) => x - y); let e = l[0]?.at(-1)?.n ?? 0, d = Infinity; for (let i = 1; i < u.length; i++) d = Math.min(d, u[i] - u[i - 1]); if (d !== Infinity) e = Math.min(d, 64); return u.length ? { table: u[0], esz: e } : {}; };
  const scan = (key: number, at: number, size: number, start: bigint, bound: number): SwitchResult | null | 'libre' => {
    const out: number[] = [], loads: { at: number; n: number }[][] = [], mask = M(size), span = bound || (size === 1 ? 256 : 1024), snap = snapAt(at), done = new Set<number>();
    const patience = bound || size === 1 ? 1024 : start === 0n ? 64 : 2;
    let seen = false, checked = false, skipped = 0, over = false;
    // Départ au milieu de l'intervalle utile : on remonte à son début
    if (start > 0n && !bound && size > 1) { for (let g = 0; g < 1024 && start > 0n; g++) { const r = one(key, at, snap, start - 1n); if (!r || r.t === -1 || !r.checked || !q.ok(r.t)) break; start--; } }
    for (let i = 0; i < span; i++) {
      const r = one(key, at, snap, (start + BigInt(i)) & mask);
      if (!r) { if (seen) break; return null; }
      if (r.checked) checked = true;
      if (r.t === -1) { if (!seen && !r.checked) return null; if (++skipped > (seen ? Math.max(40, patience) : patience)) { if (seen) { over = true; break; } return null; } continue; }
      if (!r.checked && !bound) return 'libre';
      if (!q.ok(r.t)) return out.length >= 2 && !bound ? 'libre' : null; // au-delà de la fin : la condition vue n'était pas la borne
      if (!r.loads.length && !bound) return null;
      seen = true;
      skipped = 0;
      const now = r.loads.at(-1)?.at;
      if (now !== undefined) { if (done.has(now)) continue; done.add(now); }
      out.push(r.t); loads.push(r.loads);
      if (out.length > q.max) return null;
    }
    // La condition vue ne borne pas l'index (elle n'écarte qu'une valeur)
    if (out.length && !bound && span !== 256 && !over && !(seen && skipped > 8)) return 'libre';
    return out.length && (checked || bound) ? { targets: out, bounded: true, ...table(loads) } : null;
  };
  // Conditions du chemin qui portent sur l'index : sans elles, inutile d'énumérer
  const lastCond = Math.max(-1, ...run.conds.filter((c) => c.d === t.d && c.i >= from).map((c) => c.i));
  const libres: { key: number; at: number; size: number }[] = [];
  let hit: SwitchResult | null = null;
  const cands = [...new Map(run.cuts.map((c) => [c.key, c])).values()].slice(-16).reverse();
  // De la valeur la plus proche du saut vers la plus lointaine : la première bornée est l'index
  for (const c of cands) {
    if (!c.bound && c.at > lastCond) { libres.push(c); continue; }
    const r = scan(c.key, c.at, c.size, 0n, c.bound);
    if (r === 'libre') { libres.push(c); continue; }
    if (r && (r.targets.length >= 2 || !c.bound)) { hit = r; break; }
  }
  if (lastCond < 0) libres.push(leaf);
  else if (!hit || hit.targets.length < 2) {
    const bases = [0n, ...[...run.consts].filter((c) => c !== 0n).slice(0, 14)];
    for (const b of bases) { const r = scan(leaf.key, leaf.at, leaf.size, b, 0); if (r === 'libre') { libres.push(leaf); break; } if (r && r.targets.length > (hit?.targets.length ?? 0)) { hit = r; break; } }
  }
  if (hit) return hit;
  if (noFree) return null;
  // Sans comparaison : la liste s'arrête à la première cible impossible ; l'appelant la borne
  const site = q.path[q.path.length - 1];
  for (const c of libres) {
    const snap = snapAt(c.at), s = [0n, 1n, 2n].map((v) => one(c.key, c.at, snap, v)), [r0, r1] = s, l0 = r0?.loads.at(-1), l1 = r1?.loads.at(-1);
    if (!r0 || !r1 || r0.t < 0 || r1.t < 0 || !l0 || !l1) continue;
    const esz = Math.abs(l1.at - l0.at), tb = l0.at;
    if (esz < l0.n || esz > 16) continue;
    const quick = formula(q, s, tb, esz, l0.n, (i) => one(c.key, c.at, snap, BigInt(i))?.t ?? -1), out: number[] = [];
    let lo = Infinity, closed = false;
    for (let i = 0; i < 512; i++) {
      const at = tb + i * esz;
      if (at >= lo) { closed = tb >= site && tb - site <= 16; break; } // table collée au saut, close par sa première cible
      const x = quick ? quick(i) : one(c.key, c.at, snap, BigInt(i))?.t ?? -1;
      if (x < 0 || !q.ok(x)) break;
      out.push(x);
      if (x > tb) lo = Math.min(lo, x);
    }
    if (out.length >= 2) return { targets: out, bounded: closed, table: tb, esz };
  }
  return null;
}

/** Relation linéaire entre la valeur lue dans la table et la cible, déduite de quelques essais. */
function formula(q: SwitchQuery, s: (One | null)[], tb: number, esz: number, n: number, exact: (i: number) => number): ((i: number) => number) | null {
  const p = q.prog, bits = p.psize * 8, u = (v: bigint) => BigInt.asUintN(bits, v);
  const val = (i: number) => { const a = tb + i * esz, t = n === p.psize ? p.ptrs.get(a) : undefined; return t !== undefined ? p.va(t) : p.big(a, n); };
  const to = (v: bigint) => { let t = p.toOff(u(v)); if (p.arch.cpu === 'arm' && t % 2) t -= 1; return t; };
  const pts: [bigint, bigint][] = [];
  for (let i = 0; i < s.length; i++) { const r = s[i]; if (!r || r.t < 0) return null; const l = r.loads.at(-1); if (!l || l.at !== tb + i * esz || new Set(r.loads.map((x) => x.at)).size !== 1) return null; pts.push([val(i), r.v]); }
  if (new Set(pts.map((x) => x[0])).size < 2) return null;
  for (const k of [1n, 2n, 4n, 8n]) {
    const fit = (e: (v: bigint) => bigint) => { const c = u(pts[0][1] - k * e(pts[0][0])); return pts.every(([v, t]) => u(c + k * e(v)) === u(t)) ? (v: bigint) => c + k * e(v) : null; };
    const sg = fit((v) => sx(v, n)), un = fit((v) => v);
    if (!sg && !un) continue;
    // Signé ou non : la première valeur qui les départage est exécutée pour de bon
    let pick = sg && un ? null : sg ?? un;
    return (i) => {
      const a = tb + i * esz;
      if (!p.initialized(a) || !p.initialized(a + n - 1)) return -1;
      const v = val(i);
      if (pick) return to(pick(v));
      const x = to(sg!(v)), y = to(un!(v));
      if (x === y) return x;
      const z = exact(i);
      pick = z === x ? sg : z === y ? un : null;
      return z;
    };
  }
  return null;
}
