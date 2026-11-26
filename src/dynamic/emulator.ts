// Émulateur de p-code : exécute du code de n'importe quel processeur pris en charge, sans jamais lancer le binaire.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Sleigh, type Lifted, type Varnode } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { Contexts } from '../engines/sleigh/context.ts';
import { language } from '../engines/sleigh/languages.ts';
import { enginesDir } from '../util/paths.ts';
import { parseXml, child, childrenOf, type XNode } from '../util/xml.ts';
import type { Program } from '../native/program.ts';
import { demangle } from '../native/demangle.ts';

const M = (n: number) => (1n << BigInt(n * 8)) - 1n;
const sx = (v: bigint, n: number) => BigInt.asIntN(n * 8, v);
const fb = new DataView(new ArrayBuffer(8));
const toF = (v: bigint, n: number): number => { if (n === 4) { fb.setUint32(0, Number(v & 0xffffffffn)); return fb.getFloat32(0); } if (n === 8) { fb.setBigUint64(0, v & M(8)); return fb.getFloat64(0); } if (n === 2) { const h = Number(v), s = h & 0x8000 ? -1 : 1, e = (h >> 10) & 31, f = h & 1023; return e === 0 ? s * f * 2 ** -24 : e === 31 ? (f ? NaN : s * Infinity) : s * (1 + f / 1024) * 2 ** (e - 15); } if (n === 10) { const m = v & M(8), se = Number((v >> 64n) & 0xffffn), e = se & 0x7fff; if (!e && !m) return 0; if (e === 0x7fff) return m << 1n & M(8) ? NaN : se & 0x8000 ? -Infinity : Infinity; return (se & 0x8000 ? -1 : 1) * Number(m) * 2 ** (e - 16383 - 63); } return NaN; };
const fromF = (x: number, n: number): bigint => { if (n === 4) { fb.setFloat32(0, x); return BigInt(fb.getUint32(0)); } if (n === 8) { fb.setFloat64(0, x); return fb.getBigUint64(0); } if (n === 10) { if (x === 0) return 0n; if (!Number.isFinite(x)) return Number.isNaN(x) ? 0x7fffc000000000000000n : (x < 0 ? 0xffffn : 0x7fffn) << 64n | 0x8000000000000000n; const s = x < 0 ? 0x8000n : 0n; let a = Math.abs(x), e = Math.floor(Math.log2(a)); let m = BigInt(Math.round((a / 2 ** e) * 2 ** 52)) << 11n; if (m >= 1n << 64n) { m >>= 1n; e++; } a = 0; return (s | BigInt(e + 16383)) << 64n | m; } if (n === 2) { const s = x < 0 ? 0x8000 : 0, a = Math.abs(x); if (!a) return BigInt(s); const e = Math.floor(Math.log2(a)); return BigInt(e > 15 ? s | 0x7c00 : e < -14 ? s | Math.round(a * 2 ** 24) : s | ((e + 15) << 10) | Math.round((a / 2 ** e - 1) * 1024)); } return 0n; };

/** Convention d'appel lue dans la spécification du compilateur. */
export interface Conv { sp: string; ints: string[]; stackArg: number; align: number; ret: string; ra: { reg?: string; stack?: number } }
const convCache = new Map<string, Conv>();
export function convention(langId: string, compiler: string): Conv {
  const k = `${langId}|${compiler}`, hit = convCache.get(k);
  if (hit) return hit;
  const l = language(langId), c = l.compilers.find((x) => x.id === compiler) ?? l.compilers[0], root = parseXml(readFileSync(join(enginesDir(), 'sleigh', c.spec), 'utf8'));
  const all = (n: XNode, name: string): XNode[] => [...(n.name === name ? [n] : []), ...n.children.flatMap((x) => all(x, name))];
  const sp = all(root, 'stackpointer')[0]?.attrs.register ?? 'sp', proto = all(child(all(root, 'default_proto')[0] ?? root, 'prototype') ?? all(root, 'prototype')[0] ?? root, 'prototype')[0];
  const r: Conv = { sp, ints: [], stackArg: 0, align: l.size / 8, ret: '', ra: {} };
  for (const e of proto ? childrenOf(child(proto, 'input') ?? proto, 'pentry').concat(childrenOf(child(proto, 'input') ?? proto, 'group').flatMap((g) => childrenOf(g, 'pentry'))) : []) { if (e.attrs.metatype === 'float' || e.attrs.storage === 'float' || e.attrs.storage === 'hiddenret') continue; const reg = child(e, 'register'), ad = child(e, 'addr'); if (reg?.attrs.name && !r.ints.includes(reg.attrs.name) && Number(e.attrs.maxsize ?? 8) <= 8) r.ints.push(reg.attrs.name); else if (ad?.attrs.space === 'stack') { r.stackArg = Number(ad.attrs.offset); r.align = Number(e.attrs.align ?? r.align); } }
  for (const e of proto ? childrenOf(child(proto, 'output') ?? proto, 'pentry') : []) { if (e.attrs.metatype === 'float') continue; const reg = child(e, 'register'); if (reg?.attrs.name) { r.ret = reg.attrs.name; break; } }
  const ra = all(root, 'returnaddress')[0], rr = ra && child(ra, 'register'), rv = ra && child(ra, 'varnode');
  r.ra = rr?.attrs.name ? { reg: rr.attrs.name } : rv?.attrs.space === 'stack' ? { stack: Number(rv.attrs.offset ?? 0) } : {};
  convCache.set(k, r);
  return r;
}
export interface EmuOptions { maxSteps?: number; trace?: number; until?: number; signal?: AbortSignal; onCall?: (e: Emulator, target: number, name: string) => boolean | void }
export interface EmuResult { stop: string; steps: number; ret: bigint; pc: number; trace: string[]; calls: string[]; writes: number; out: string; unknown: string[] }
class Stop extends Error {}
const BASE_STACK = 0x7ff0_0000_0000 / 2, SENT = 0x7fee_dead_0000 / 2;

export class Emulator {
  readonly p: Program; readonly s: Sleigh; readonly conv: Conv; readonly regs: Uint8Array; readonly rdv: DataView; readonly uniq: Uint8Array; readonly udv: DataView;
  #pages = new Map<number, Uint8Array>(); #cache = new Map<number, Lifted>(); #ctx: Uint32Array; #cx: Contexts; #ctxT: Uint32Array | null; #thumb = false; #be: boolean; #wrap: number;
  pc = 0; steps = 0; heap: number; out = ''; calls: string[] = []; unknown = new Set<string>(); writes = 0; #stackTop: number; #sizes = new Map<number, number>(); files = 0;
  constructor(p: Program) {
    this.p = p;
    this.s = Sleigh.get(p.arch.lang);
    this.conv = convention(p.arch.lang, p.arch.compiler);
    this.#be = this.s.bigEndian;
    let max = 0x10000;
    for (const r of this.s.registers.values()) max = Math.max(max, r.off + r.size);
    this.regs = new Uint8Array(max + 64); this.rdv = new DataView(this.regs.buffer);
    this.uniq = new Uint8Array(1 << 24); this.udv = new DataView(this.uniq.buffer);
    this.#ctx = this.s.context(p.context);
    this.#cx = new Contexts(this.s);
    this.#ctxT = p.arch.cpu === 'arm' ? this.s.context({ ...p.context, TMode: 1 }) : null;
    this.#wrap = p.arch.bits >= 64 ? 0 : 2 ** Math.max(16, p.arch.bits === 16 ? 24 : p.arch.bits);
    const top = p.arch.bits >= 64 ? BASE_STACK : p.arch.bits === 32 ? 0xbffe0000 : 0xfe00;
    this.#stackTop = top;
    this.heap = p.arch.bits >= 64 ? 0x6000_0000_0000 / 4 : p.arch.bits === 32 ? 0x70000000 : 0x8000;
    for (const t of this.s.tracked) this.setReg(t.reg, t.val);
    this.setReg(this.conv.sp, BigInt(top));
    // Zone locale du fil (canari, TEB) : pages à zéro
    const tls = this.alloc(0x4000);
    for (const r of ['FS_OFFSET', 'GS_OFFSET', 'tpidr_el0', 'tls', 'tp']) if (this.s.registers.has(r)) this.setReg(r, BigInt(tls + 0x1000));
  }
  // ---------- Mémoire ----------
  #page(n: number, write: boolean): Uint8Array | null {
    let g = this.#pages.get(n);
    if (g) return g;
    const a = n * 4096;
    let any = false;
    for (let o = 0; o < 4096; o += 256) if (this.p.mapped(a + o)) { any = true; break; }
    if (!any && !write) { if (!this.p.segs.some((s) => s.start < a + 4096 && s.end > a)) return null; any = true; }
    g = new Uint8Array(4096);
    if (any) for (const s of this.p.segs) { const lo = Math.max(a, s.start), hi = Math.min(a + 4096, s.end); if (hi <= lo) continue; const d = s.data.subarray(lo - s.start, hi - s.start); g.set(d, lo - a); }
    // Pointeurs relogés par le chargeur
    if (any && this.p.ptrs.size) for (let o = 0; o < 4096; o += this.p.psize >= 8 ? 4 : 2) { const t = this.p.ptrs.get(a + o); if (t !== undefined && o + this.p.psize <= 4096) { let v = this.p.va(t); for (let i = 0; i < this.p.psize; i++) { g[o + (this.p.arch.le ? i : this.p.psize - 1 - i)] = Number(v & 255n); v >>= 8n; } } }
    this.#pages.set(n, g);
    return g;
  }
  /** Rend une zone accessible. */
  map(a: number, n: number) { for (let q = Math.floor(a / 4096); q <= Math.floor((a + n - 1) / 4096); q++) this.#page(q, true); }
  alloc(n: number): number { const a = this.heap; n = Math.max(1, n); this.heap += (n + 4095 + 32) & ~15; this.heap = Math.ceil(this.heap / 16) * 16; this.map(a, n); this.#sizes.set(a, n); return a; }
  readBytes(a: number, n: number): Uint8Array { const r = new Uint8Array(n); for (let i = 0; i < n;) { const q = Math.floor((a + i) / 4096), o = (a + i) - q * 4096, k = Math.min(n - i, 4096 - o), g = this.#page(q, false); if (!g) { if (Math.abs(a - this.#stackTop) < 0x200000) { this.map(a + i, k); i += k; continue; } throw new Stop(`lecture à l'adresse non mappée ${this.p.fmt(a + i)}`); } r.set(g.subarray(o, o + k), i); i += k; } return r; }
  writeBytes(a: number, b: Uint8Array) { for (let i = 0; i < b.length;) { const q = Math.floor((a + i) / 4096), o = (a + i) - q * 4096, k = Math.min(b.length - i, 4096 - o); let g = this.#page(q, false); if (!g) { if (a > 0xffff && (Math.abs(a - this.#stackTop) < 0x200000)) g = this.#page(q, true)!; else throw new Stop(`écriture à l'adresse non mappée ${this.p.fmt(a + i)}`); } g.set(b.subarray(i, i + k), o); i += k; } this.writes++; }
  load(a: number, n: number): bigint { const b = this.readBytes(a, n); let v = 0n; if (this.#be) for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(b[i]); else for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; }
  store(a: number, n: number, v: bigint) { const b = new Uint8Array(n); for (let i = 0; i < n; i++) { b[this.#be ? n - 1 - i : i] = Number(v & 255n); v >>= 8n; } this.writeBytes(a, b); }
  cstr(a: number, max = 65536): string { let o = ''; const l: number[] = []; for (let i = 0; i < max; i++) { const c = this.readBytes(a + i, 1)[0]; if (!c) break; l.push(c); } o = Buffer.from(l).toString('utf8'); return o; }
  // ---------- Registres ----------
  setReg(name: string, v: bigint) { const r = this.s.registers.get(name) ?? [...this.s.registers.entries()].find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1]; if (!r) throw new Error(`Registre inconnu : ${name}`); this.#put(this.regs, this.rdv, r.off, r.size, v); }
  reg(name: string): bigint { const r = this.s.registers.get(name) ?? [...this.s.registers.entries()].find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1]; if (!r) throw new Error(`Registre inconnu : ${name}`); return this.#fetch(this.regs, this.rdv, r.off, r.size); }
  #fetch(b: Uint8Array, d: DataView, o: number, n: number): bigint { const le = !this.#be; switch (n) { case 1: return BigInt(b[o]); case 2: return BigInt(d.getUint16(o, le)); case 4: return BigInt(d.getUint32(o, le)); case 8: return d.getBigUint64(o, le); } let v = 0n; if (le) for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i]); else for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(b[o + i]); return v; }
  #put(b: Uint8Array, d: DataView, o: number, n: number, v: bigint) { const le = !this.#be; switch (n) { case 1: b[o] = Number(v & 255n); return; case 2: d.setUint16(o, Number(v & 0xffffn), le); return; case 4: d.setUint32(o, Number(v & 0xffffffffn), le); return; case 8: d.setBigUint64(o, v & 0xffffffffffffffffn, le); return; } for (let i = 0; i < n; i++) { b[o + (le ? i : n - 1 - i)] = Number(v & 255n); v >>= 8n; } }
  #get(v: Varnode): bigint {
    if (v.space === 0) return v.off & M(v.size);
    if (v.space === this.s.uniqueSpace) return this.#fetch(this.uniq, this.udv, Number(v.off) & 0xffffff, v.size);
    if (v.space === this.s.codeSpace.index) return this.load(this.#addr(v.off), v.size);
    if (v.space === this.s.registerSpace) return this.#fetch(this.regs, this.rdv, Number(v.off), v.size);
    return this.load(this.#addr(v.off) + v.space * 0x10000000, v.size);
  }
  #set(v: Varnode, x: bigint) {
    x &= M(v.size);
    if (v.space === this.s.uniqueSpace) this.#put(this.uniq, this.udv, Number(v.off) & 0xffffff, v.size, x);
    else if (v.space === this.s.registerSpace) this.#put(this.regs, this.rdv, Number(v.off), v.size, x);
    else if (v.space === this.s.codeSpace.index) this.store(this.#addr(v.off), v.size, x);
    else if (v.space !== 0) { this.map(this.#addr(v.off) + v.space * 0x10000000, v.size); this.store(this.#addr(v.off) + v.space * 0x10000000, v.size, x); }
  }
  #addr(v: bigint): number { const a = this.p.toOff(v); if (a < 0) { const n = Number(v); return Number.isSafeInteger(n) ? n : Number(BigInt.asUintN(47, v)); } return this.#wrap ? a % this.#wrap : a; }
  // ---------- Exécution ----------
  #lift(a: number): Lifted {
    const k = this.#thumb ? a + 0.5 : a, c = this.#cache.get(k);
    if (c) return c;
    const fetch = (x: bigint, n: number) => { const o = this.p.toOff(x); if (o < 0) return null; try { return this.readBytes(o, n); } catch { for (let m = n - 1; m > 0; m--) { try { const b = new Uint8Array(n); b.set(this.readBytes(o, m)); return b; } catch { /* plus court */ } } return null; } };
    const base = this.#thumb && this.#ctxT ? this.#ctxT : this.#ctx;
    const l = this.s.lift(this.p.va(a), fetch, this.#cx.get(a, base), true);
    if (l.commits.length || this.#cx.has(a)) for (const t of this.#cx.note(a, l.len, l.commits, base, (x) => this.p.toOff(x))) { this.#cache.delete(t); this.#cache.delete(t + 0.5); }
    if (this.#cache.size > 200_000) this.#cache.clear();
    this.#cache.set(k, l);
    return l;
  }
  #goto(v: bigint) { let a = this.#addr(v); if (this.p.arch.cpu === 'arm') { if (a % 2) { this.#thumb = true; a--; } } this.pc = a; }
  /** Exécute une instruction ; renvoie la cible d'un appel, le cas échéant. */
  step(): { insn: Lifted; call?: number; ret?: boolean } {
    const at = this.pc, l = this.#lift(at), next = at + l.len, ops = l.ops;
    this.steps++;
    let call: number | undefined, ret = false;
    this.pc = next;
    for (let i = 0, guard = 0; i < ops.length; i++) {
      if (++guard > 100_000) throw new Stop('boucle interne sans fin');
      const o = ops[i], I = o.in, n = o.out?.size ?? 0;
      const jump = (): boolean => { if (I[0].space === 0) { i += Number(sx(I[0].off, 8 >= I[0].size ? I[0].size : 8)) - 1; return false; } return true; };
      switch (o.op) {
        case OP.COPY: this.#set(o.out!, this.#get(I[0])); break;
        case OP.LOAD: { const sp = Number(I[0].off), a = this.#get(I[1]), ws = this.s.spaces[sp]?.wordsize ?? 1; if (sp === this.s.registerSpace) this.#set(o.out!, this.#fetch(this.regs, this.rdv, Number(a), n)); else this.#set(o.out!, this.load(this.#addr(a * BigInt(ws)) + (sp === this.s.codeSpace.index || sp === 0 ? 0 : sp * 0x10000000), n)); break; }
        case OP.STORE: { const sp = Number(I[0].off), a = this.#get(I[1]), v = this.#get(I[2]), ws = this.s.spaces[sp]?.wordsize ?? 1; if (sp === this.s.registerSpace) this.#put(this.regs, this.rdv, Number(a), I[2].size, v); else { const q = this.#addr(a * BigInt(ws)) + (sp === this.s.codeSpace.index || sp === 0 ? 0 : sp * 0x10000000); if (sp !== this.s.codeSpace.index && sp !== 0) this.map(q, I[2].size); this.store(q, I[2].size, v); } break; }
        case OP.BRANCH: if (jump()) { this.#goto(I[0].off); i = ops.length; } break;
        case OP.CBRANCH: if (this.#get(I[1]) & 1n) { if (jump()) { this.#goto(I[0].off); i = ops.length; } } break;
        case OP.BRANCHIND: this.#goto(this.#get(I[0])); i = ops.length; break;
        case OP.CALL: this.#goto(I[0].off); call = this.pc; i = ops.length; break;
        case OP.CALLIND: this.#goto(this.#get(I[0])); call = this.pc; i = ops.length; break;
        case OP.RETURN: this.#goto(this.#get(I[0])); ret = true; i = ops.length; break;
        case OP.CALLOTHER: this.#other(this.s.userops[Number(I[0].off)] ?? '?', I.slice(1), o.out); break;
        default: if (o.out) this.#set(o.out, this.#eval(o.op, I, n)); else if (o.op !== OP.SEGMENTOP) throw new Stop(`opération p-code ${o.op} non prise en charge`);
      }
    }
    for (const c of l.commits) if (this.#ctxT) { const m = this.#cx.mode(c); if (m !== null && this.#addr(c.addr) === this.pc) this.#thumb = m === 1; }
    return { insn: l, call, ret };
  }
  #eval(op: number, I: Varnode[], n: number): bigint {
    const a = this.#get(I[0]), b = I[1] ? this.#get(I[1]) : 0n, s = I[0].size, B = (x: boolean) => (x ? 1n : 0n);
    switch (op) {
      case OP.INT_ADD: return a + b; case OP.INT_SUB: return a - b; case OP.INT_MULT: return a * b;
      case OP.INT_AND: case OP.BOOL_AND: return a & b; case OP.INT_OR: case OP.BOOL_OR: return a | b; case OP.INT_XOR: case OP.BOOL_XOR: return a ^ b;
      case OP.INT_EQUAL: return B(a === b); case OP.INT_NOTEQUAL: return B(a !== b); case OP.INT_LESS: return B(a < b); case OP.INT_LESSEQUAL: return B(a <= b);
      case OP.INT_SLESS: return B(sx(a, s) < sx(b, s)); case OP.INT_SLESSEQUAL: return B(sx(a, s) <= sx(b, s));
      case OP.INT_ZEXT: return a; case OP.INT_SEXT: return sx(a, s);
      case OP.INT_CARRY: return B(a + b > M(s)); case OP.INT_SCARRY: { const r = sx(a, s) + sx(b, s); return B(r !== sx(r, s)); } case OP.INT_SBORROW: { const r = sx(a, s) - sx(b, s); return B(r !== sx(r, s)); }
      case OP.INT_2COMP: return -a; case OP.INT_NEGATE: return ~a; case OP.BOOL_NEGATE: return a ? 0n : 1n;
      case OP.INT_LEFT: return b >= BigInt(s * 8) ? 0n : a << b; case OP.INT_RIGHT: return b >= BigInt(s * 8) ? 0n : a >> b; case OP.INT_SRIGHT: { const x = sx(a, s); return b >= BigInt(s * 8) ? (x < 0n ? -1n : 0n) : x >> b; }
      case OP.INT_DIV: if (!b) throw new Stop('division par zéro'); return a / b; case OP.INT_REM: if (!b) throw new Stop('division par zéro'); return a % b;
      case OP.INT_SDIV: if (!b) throw new Stop('division par zéro'); return sx(a, s) / sx(b, s); case OP.INT_SREM: if (!b) throw new Stop('division par zéro'); return sx(a, s) % sx(b, s);
      case OP.PIECE: return (a << BigInt(I[1].size * 8)) | b; case OP.SUBPIECE: return a >> (b * 8n);
      case OP.POPCOUNT: { let c = 0n; for (let v = a; v; v &= v - 1n) c++; return c; } case OP.LZCOUNT: { let c = 0; for (let k = s * 8 - 1; k >= 0 && !((a >> BigInt(k)) & 1n); k--) c++; return BigInt(c); }
      case OP.FLOAT_EQUAL: return B(toF(a, s) === toF(b, s)); case OP.FLOAT_NOTEQUAL: return B(toF(a, s) !== toF(b, s)); case OP.FLOAT_LESS: return B(toF(a, s) < toF(b, s)); case OP.FLOAT_LESSEQUAL: return B(toF(a, s) <= toF(b, s)); case OP.FLOAT_NAN: return B(Number.isNaN(toF(a, s)));
      case OP.FLOAT_ADD: return fromF(toF(a, s) + toF(b, s), n); case OP.FLOAT_SUB: return fromF(toF(a, s) - toF(b, s), n); case OP.FLOAT_MULT: return fromF(toF(a, s) * toF(b, s), n); case OP.FLOAT_DIV: return fromF(toF(a, s) / toF(b, s), n);
      case OP.FLOAT_NEG: return a ^ (1n << BigInt(s * 8 - 1)); case OP.FLOAT_ABS: return a & ~(1n << BigInt(s * 8 - 1)); case OP.FLOAT_SQRT: return fromF(Math.sqrt(toF(a, s)), n);
      case OP.INT2FLOAT: return fromF(Number(sx(a, s)), n); case OP.FLOAT2FLOAT: return fromF(toF(a, s), n); case OP.TRUNC: { const x = toF(a, s); return Number.isFinite(x) ? BigInt(Math.trunc(x)) : 1n << BigInt(n * 8 - 1); }
      case OP.CEIL: return fromF(Math.ceil(toF(a, s)), n); case OP.FLOOR: return fromF(Math.floor(toF(a, s)), n); case OP.ROUND: return fromF(Math.round(toF(a, s)), n);
      case OP.SEGMENTOP: return a * 16n + b; case OP.CAST: return a;
      default: throw new Stop(`opération p-code ${op} non prise en charge`);
    }
  }
  /** Opérations propres au processeur, décrites par un nom dans SLEIGH. */
  #other(name: string, I: Varnode[], out?: Varnode) {
    const set = (v: bigint) => { if (out) this.#set(out, v); }, v = (k: number) => (I[k] ? this.#get(I[k]) : 0n);
    const lanes = (w: number, f: (x: bigint, y: bigint, i: number) => bigint) => { const n = out!.size, a = v(0), b = v(1), bits = BigInt(w * 8), m = M(w); let r = 0n; for (let i = 0; i < n / w; i++) { const sh = BigInt(i) * bits; r |= (f((a >> sh) & m, (b >> sh) & m, i) & m) << sh; } set(r); };
    const q = name.toLowerCase();
    const wOf: Record<string, number> = { b: 1, w: 2, d: 4, q: 8 };
    let m: RegExpMatchArray | null;
    if ((m = q.match(/^v?(pcmpeq|pcmpgt|padd|psub|pminu|pmaxu|pmins|pmaxs|pand|por|pxor|pmulld|pmullw|pavgb?)([bwdq])?(_\w+)?$/)) && out && out.size >= 8) {
      const w = wOf[m[2] ?? 'd'] ?? 1, sg = (x: bigint) => sx(x, w), k = m[1];
      return lanes(k === 'pmullw' ? 2 : k === 'pmulld' ? 4 : w, (x, y) => (k === 'pcmpeq' ? (x === y ? -1n : 0n) : k === 'pcmpgt' ? (sg(x) > sg(y) ? -1n : 0n) : k === 'padd' ? x + y : k === 'psub' ? x - y : k === 'pminu' ? (x < y ? x : y) : k === 'pmaxu' ? (x > y ? x : y) : k === 'pmins' ? (sg(x) < sg(y) ? x : y) : k === 'pmaxs' ? (sg(x) > sg(y) ? x : y) : k === 'pand' ? x & y : k === 'por' ? x | y : k === 'pxor' ? x ^ y : k.startsWith('pmul') ? x * y : (x + y + 1n) >> 1n));
    }
    if (/^v?pmovmskb/.test(q)) { const a = v(I.length > 1 ? 1 : 0), n = I[I.length > 1 ? 1 : 0].size; let r = 0n; for (let i = 0; i < n; i++) if ((a >> BigInt(i * 8 + 7)) & 1n) r |= 1n << BigInt(i); return set(r); }
    if (/^v?pshufb/.test(q)) { const a = v(0), b = v(1); let r = 0n; for (let i = 0; i < out!.size; i++) { const c = (b >> BigInt(i * 8)) & 255n; if (!(c & 0x80n)) r |= ((a >> ((c & 15n) * 8n)) & 255n) << BigInt(i * 8); } return set(r); }
    if (/^(setisamode|datamemorybarrier|datasynchronizationbarrier|instructionsynchronizationbarrier|lock|unlock|hint\w*|nop|pause|endbr|prefetch\w*|clflush|mfence|lfence|sfence|cacheinvalidate\w*|fence\w*|fence|sync|isync|eieio|disable\w*|enable\w*|exclusivemonitor\w*|clearexclusivelocal|hintpreload\w*)$/.test(q)) return set(0n);
    if (/hasexclusiveaccess|exclusivemonitorpass|exclusivemonitorsstatus/.test(q)) return set(/status/.test(q) ? 0n : 1n);
    if (/^rdtsc|^gettimebase|^rdcycle/.test(q)) return set(BigInt(this.steps));
    if (/^cpuid/.test(q)) return set(0n);
    if (/^(swi|syscall|software_interrupt|callsupervisor|ecall|trap|sysenter)/.test(q)) throw new Stop(`appel système (${name})`);
    if (/breakpoint|invalidinstruction|undefinedinstruction|software_udf|software_bkpt|illegal/.test(q)) throw new Stop(`instruction de piège (${name})`);
    this.unknown.add(name);
    set(0n);
  }
  /** Retour immédiat d'une fonction remplacée. */
  #leave(v: bigint | null) {
    if (v !== null && this.conv.ret) this.setReg(this.conv.ret, v);
    if (this.conv.ra.reg) { const r = this.conv.ra.reg; this.#goto(this.reg(r)); } else { const sp = this.reg(this.conv.sp), ps = this.p.psize; this.#goto(this.load(this.#addr(sp), ps)); this.setReg(this.conv.sp, sp + BigInt(ps)); }
    if (this.#ctxT && this.conv.ra.reg) this.#thumb = !!(this.reg(this.conv.ra.reg) & 1n);
  }
  arg(i: number): bigint { const c = this.conv; if (i < c.ints.length) return this.reg(c.ints[i]); const k = i - c.ints.length; return this.load(this.#addr(this.reg(c.sp)) + c.stackArg + k * Math.max(c.align, this.p.psize), this.p.psize); }
  #stub(name: string): bigint | null | undefined {
    const n = name.replace(/^_+/, '').replace(/@\d+$/, '').replace(/^\w+!/, ''), A = (i: number) => this.#addr(this.arg(i)), N = (i: number) => Number(BigInt.asUintN(32, this.arg(i)));
    const str = (a: number) => this.readBytes(a, this.#len(a));
    switch (n) {
      case 'malloc': case 'xmalloc': case 'Znwm': case 'Znam': case 'operator new': case 'rust_alloc': case 'LocalAlloc_': return BigInt(this.alloc(N(0)));
      case 'calloc': return BigInt(this.alloc(N(0) * N(1)));
      case 'realloc': { const o = A(0), a = this.alloc(N(1)); if (o) this.writeBytes(a, this.readBytes(o, Math.min(this.#sizes.get(o) ?? 0, N(1)))); return BigInt(a); }
      case 'free': case 'ZdlPv': case 'ZdaPv': case 'HeapFree': case 'LocalFree': case 'GlobalFree': case 'VirtualFree': return 1n;
      case 'HeapAlloc': case 'RtlAllocateHeap': return BigInt(this.alloc(N(2))); case 'LocalAlloc': case 'GlobalAlloc': case 'VirtualAlloc': return BigInt(this.alloc(N(1)));
      case 'GetProcessHeap': return 0x1000n;
      case 'strlen': case 'lstrlenA': return BigInt(this.#len(A(0)));
      case 'wcslen': case 'lstrlenW': { const w = this.p.os === 'windows' ? 2 : 4; let k = 0; while (this.load(A(0) + k * w, w)) k++; return BigInt(k); }
      case 'memcpy': case 'memmove': case 'memcpy_s': case 'RtlMoveMemory': case 'RtlCopyMemory': case 'memmove_chk': case 'memcpy_chk': if (N(2)) this.writeBytes(A(0), this.readBytes(A(1), N(2))); return this.arg(0);
      case 'memset': case 'RtlFillMemory': case 'memset_chk': if (N(2)) this.writeBytes(A(0), new Uint8Array(N(2)).fill(Number(this.arg(1) & 255n))); return this.arg(0);
      case 'bzero': case 'RtlZeroMemory': if (N(1)) this.writeBytes(A(0), new Uint8Array(N(1))); return this.arg(0);
      case 'memcmp': { const x = this.readBytes(A(0), N(2)), y = this.readBytes(A(1), N(2)); for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return BigInt.asUintN(64, BigInt(x[i] - y[i])); return 0n; }
      case 'memchr': { const x = this.readBytes(A(0), N(2)), k = x.indexOf(Number(this.arg(1) & 255n)); return k < 0 ? 0n : this.arg(0) + BigInt(k); }
      case 'strcpy': case 'lstrcpyA': case 'strcpy_chk': { const s = str(A(1)); this.writeBytes(A(0), Uint8Array.from([...s, 0])); return this.arg(0); }
      case 'strncpy': { const s = str(A(1)), b = new Uint8Array(N(2)); b.set(s.subarray(0, b.length)); this.writeBytes(A(0), b); return this.arg(0); }
      case 'strcat': case 'lstrcatA': { const d = A(0), l = this.#len(d); this.writeBytes(d + l, Uint8Array.from([...str(A(1)), 0])); return this.arg(0); }
      case 'strcmp': case 'lstrcmpA': case 'strcoll': { const x = Buffer.from(str(A(0))), y = Buffer.from(str(A(1))); return BigInt.asUintN(64, BigInt(Buffer.compare(x, y))); }
      case 'strcasecmp': case 'stricmp': case 'lstrcmpiA': { const x = Buffer.from(str(A(0))).toString('latin1').toLowerCase(), y = Buffer.from(str(A(1))).toString('latin1').toLowerCase(); return BigInt.asUintN(64, BigInt(x < y ? -1 : x > y ? 1 : 0)); }
      case 'strncmp': { const x = Buffer.from(str(A(0))).subarray(0, N(2)), y = Buffer.from(str(A(1))).subarray(0, N(2)); return BigInt.asUintN(64, BigInt(Buffer.compare(x, y))); }
      case 'strchr': case 'strrchr': { const s = Buffer.from(str(A(0))), c = Number(this.arg(1) & 255n), k = n === 'strchr' ? (c ? s.indexOf(c) : s.length) : s.lastIndexOf(c); return k < 0 ? 0n : this.arg(0) + BigInt(k); }
      case 'strstr': { const k = Buffer.from(str(A(0))).indexOf(Buffer.from(str(A(1)))); return k < 0 ? 0n : this.arg(0) + BigInt(k); }
      case 'strdup': { const s = str(A(0)), a = this.alloc(s.length + 1); this.writeBytes(a, Uint8Array.from([...s, 0])); return BigInt(a); }
      case 'atoi': case 'atol': { const x = parseInt(this.cstr(A(0)), 10); return BigInt.asUintN(64, BigInt(Number.isNaN(x) ? 0 : x)); }
      case 'toupper': { const c = N(0); return BigInt(c >= 97 && c <= 122 ? c - 32 : c); } case 'tolower': { const c = N(0); return BigInt(c >= 65 && c <= 90 ? c + 32 : c); }
      case 'isalpha': case 'isdigit': case 'isalnum': case 'isspace': case 'isupper': case 'islower': case 'isxdigit': case 'isprint': { const c = String.fromCharCode(N(0) & 255); return BigInt(({ isalpha: /[A-Za-z]/, isdigit: /\d/, isalnum: /[A-Za-z0-9]/, isspace: /\s/, isupper: /[A-Z]/, islower: /[a-z]/, isxdigit: /[0-9a-fA-F]/, isprint: /[ -~]/ } as any)[n].test(c) ? 1 : 0); }
      case 'abs': return BigInt(Math.abs(N(0) | 0));
      case 'puts': this.out += this.cstr(A(0)) + '\n'; return 1n;
      case 'putchar': this.out += String.fromCharCode(N(0) & 255); return this.arg(0);
      case 'printf': case 'wprintf': { const f = this.cstr(A(0)); this.out += this.#fmt(f, 1); return BigInt(f.length); }
      case 'sprintf': { const t = Buffer.from(this.#fmt(this.cstr(A(1)), 2)); this.writeBytes(A(0), Uint8Array.from([...t, 0])); return BigInt(t.length); }
      case 'snprintf': { const t = Buffer.from(this.#fmt(this.cstr(A(2)), 3)), k = N(1); if (k) this.writeBytes(A(0), Uint8Array.from([...t.subarray(0, k - 1), 0])); return BigInt(t.length); }
      case 'printf_chk': case 'fprintf': { const f = this.cstr(A(1)); this.out += this.#fmt(f, 2); return BigInt(f.length); }
      case 'time': case 'GetTickCount': case 'GetTickCount64': case 'clock': return BigInt(this.steps);
      case 'rand': return BigInt((this.steps * 1103515245 + 12345) & 0x7fff); case 'srand': case 'Sleep': case 'fflush': case 'setlocale': case 'InitializeCriticalSection': case 'EnterCriticalSection': case 'LeaveCriticalSection': case 'SetLastError': return 0n;
      case 'GetLastError': return 0n; case 'IsDebuggerPresent': return 0n;
      case 'errno_location': case 'error': { return BigInt(this.alloc(16)); }
      case 'abort': case 'exit': case 'ExitProcess': case 'stack_chk_fail': case 'fastfail': case 'assert_fail': throw new Stop(`fin demandée par ${n}`);
    }
    return undefined;
  }
  #len(a: number): number { let k = 0; while (this.readBytes(a + k, 1)[0]) { if (++k > 1 << 20) break; } return k; }
  #fmt(f: string, first: number): string { let k = first; return f.replace(/%[-+ #0]*(\d+|\*)?(?:\.(\d+|\*))?(hh|h|ll|l|z|j|t|I64)?([diouxXcspn%])/g, (_m, _w, _p, ln, c) => { if (c === '%') return '%'; const v = this.arg(k++); switch (c) { case 's': return this.cstr(this.#addr(v)); case 'c': return String.fromCharCode(Number(v & 255n)); case 'd': case 'i': return String(/ll|l|z|j|I64/.test(ln ?? '') && this.p.psize === 8 ? BigInt.asIntN(64, v) : BigInt.asIntN(32, v)); case 'u': return String(BigInt.asUintN(/ll|l|z|j|I64/.test(ln ?? '') && this.p.psize === 8 ? 64 : 32, v)); case 'x': case 'p': return v.toString(16); case 'X': return v.toString(16).toUpperCase(); case 'o': return v.toString(8); default: return ''; } }); }
  /** Appelle une fonction avec la convention du compilateur et attend son retour. */
  call(addr: number, args: bigint[], o: EmuOptions = {}): EmuResult {
    const c = this.conv, ps = this.p.psize, sent = this.p.arch.bits >= 64 ? SENT : this.p.arch.bits === 32 ? 0xfffffff0 : 0xfff0;
    let sp = (this.#stackTop - 0x4000) & ~15;
    if (this.p.arch.bits >= 64) sp = Math.floor((this.#stackTop - 0x4000) / 16) * 16;
    const extra = args.slice(c.ints.length);
    sp -= Math.ceil((extra.length * Math.max(c.align, ps) + c.stackArg + 64) / 16) * 16;
    if (c.ra.stack !== undefined) sp -= ps;
    this.map(sp - 0x8000, 0x8000 + 0x4000);
    extra.forEach((v, i) => this.store(sp + c.stackArg + i * Math.max(c.align, ps), ps, v));
    args.slice(0, c.ints.length).forEach((v, i) => this.setReg(c.ints[i], v));
    this.setReg(c.sp, BigInt(sp));
    if (c.ra.reg) this.setReg(c.ra.reg, BigInt(sent)); else this.store(sp, ps, BigInt(sent));
    if (this.s.registers.has('t9')) this.setReg('t9', this.p.va(addr));
    return this.run(addr, { ...o }, sent);
  }
  run(addr: number, o: EmuOptions, sent = -1): EmuResult {
    const max = o.maxSteps ?? 1_000_000, trace: string[] = [], start = this.steps;
    let stop = '';
    this.#thumb = this.p.arch.cpu === 'arm' && (this.p.thumb.has(addr) || !!this.p.context.TMode || addr % 2 === 1);
    this.pc = addr - (this.#thumb && addr % 2 ? 1 : 0);
    const wrapSent = this.#wrap ? sent % this.#wrap : sent;
    try {
      for (;;) {
        if (this.pc === sent || this.pc === wrapSent || (sent > 0 && this.pc === sent - 1)) { stop = 'retour de la fonction'; break; }
        if (o.until !== undefined && this.pc === o.until && this.steps > start) { stop = 'adresse d’arrêt atteinte'; break; }
        if (this.steps - start >= max) { stop = `limite de ${max} instructions`; break; }
        if ((this.steps & 0x3fff) === 0 && o.signal?.aborted) { stop = 'annulé'; break; }
        // Import ou talon : remplacé
        const im = this.p.importAt.get(this.pc), sy = this.p.symsAt.get(this.pc);
        const name = im?.name ?? (sy && (sy.kind === 'import' || /^(malloc|calloc|free|memcpy|memset|memmove|strlen|strcmp|printf|puts)$/.test(sy.name)) ? sy.name : '');
        if (name || (!this.p.mapped(this.pc) && this.pc !== sent)) {
          if (!name) { const slot = [...this.p.importAt.entries()].find(([a]) => { try { return this.#addr(this.load(a, this.p.psize)) === this.pc && this.pc; } catch { return false; } }); if (!slot && this.pc < 0x10000) { stop = `saut vers ${this.p.fmt(this.pc)} (import non résolu ou pointeur nul)`; break; } if (!slot) { stop = `exécution hors du programme : ${this.p.fmt(this.pc)}`; break; } }
          const r = o.onCall?.(this, this.pc, name) ? null : this.#stub(demangle(name) && /operator new/.test(demangle(name)!) ? 'operator new' : name);
          if (this.calls.length < 2000) this.calls.push(`${name}(${[0, 1, 2, 3].map((i) => { try { return '0x' + this.arg(i).toString(16); } catch { return '?'; } }).join(', ')})${r === undefined ? ' → simulé par 0' : r === null ? '' : ` → 0x${r.toString(16)}`}`);
          if (r === undefined) this.unknown.add(name);
          this.#leave(r === undefined ? 0n : r);
          continue;
        }
        const at = this.pc, { insn, call } = this.step();
        if (o.trace && trace.length < o.trace) trace.push(`${this.p.fmt(at)}  ${insn.mnemonic} ${insn.body}`);
        // Appel par une case d'import (call [IAT]) : la cible est la case elle-même
        if (call !== undefined && !this.p.mapped(call)) { const l = insn.ops.flatMap((q) => q.in).map((z) => (z.space === this.s.codeSpace.index || z.space === 0 ? this.p.toOff(z.off) : -1)).find((z) => this.p.importAt.has(z)); const im2 = l !== undefined ? this.p.importAt.get(l) : undefined; if (im2) { const r = this.#stub(im2.name); if (this.calls.length < 2000) this.calls.push(`${im2.name}(${[0, 1, 2, 3].map((i) => { try { return '0x' + this.arg(i).toString(16); } catch { return '?'; } }).join(', ')})${r === undefined ? ' → simulé par 0' : r === null ? '' : ` → 0x${r.toString(16)}`}`); if (r === undefined) this.unknown.add(im2.name); this.#leave(r === undefined ? 0n : r); } }
        else if (call !== undefined && this.calls.length < 2000 && o.trace) this.calls.push(`appel ${this.p.displayName(call) ?? this.p.fmt(call)}`);
      }
    } catch (e: any) { stop = e instanceof Stop ? e.message : `erreur : ${e.message}`; stop += ` (à ${this.p.fmt(this.pc)})`; }
    let ret = 0n;
    try { if (this.conv.ret) ret = this.reg(this.conv.ret); } catch { /* sans registre de retour */ }
    return { stop, steps: this.steps - start, ret, pc: this.pc, trace, calls: this.calls, writes: this.writes, out: this.out, unknown: [...this.unknown] };
  }
}
