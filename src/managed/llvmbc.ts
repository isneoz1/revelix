// LLVM bitcode (.bc, .llvmbc sections, DXIL, Metal AIR): module, types, functions, metadata, readable intermediate code.
import { Bin } from '../util/bin.ts';
import { cutList, cutText } from '../util/cut.ts';

type V = number | bigint;
interface AbbrevOp { k: 'lit' | 'fixed' | 'vbr' | 'array' | 'char6' | 'blob'; v: number; big?: bigint }
interface Rec { code: number; ops: V[]; blob?: Buffer }
interface Block { id: number; recs: Rec[]; subs: Block[]; seq: (Rec | Block)[] }
const CH6 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._';

class Bits {
  b: Buffer; p = 0; end: number;
  constructor(b: Buffer) { this.b = b; this.end = b.length * 8; }
  read(n: number): number { if (this.p + n > this.end) throw new RangeError('truncated bitcode'); let v = 0, g = 0; while (g < n) { const k = this.p & 7, t = Math.min(8 - k, n - g); v += ((this.b[this.p >>> 3] >>> k) & ((1 << t) - 1)) * 2 ** g; g += t; this.p += t; } return v; }
  fixed(n: number): V { if (n <= 32) return this.read(n); const lo = this.read(32), hi = this.read(n - 32); return hi < 0x200000 ? hi * 4294967296 + lo : (BigInt(hi) << 32n) | BigInt(lo); }
  vbr(n: number): V { const hi = 2 ** (n - 1); let v = 0, m = 1, sh = 0; for (;;) { const x = this.read(n), c = x >= hi ? x - hi : x; if (sh + n - 1 > 52) { let bv = BigInt(v) + (BigInt(c) << BigInt(sh)), s = sh + n - 1, y = x; while (y >= hi) { y = this.read(n); bv += BigInt(y >= hi ? y - hi : y) << BigInt(s); s += n - 1; if (s > 140) throw new RangeError('integer too long'); } bv = BigInt.asUintN(64, bv); return bv < 9007199254740992n ? Number(bv) : bv; } v += c * m; if (x < hi) return v; m *= hi; sh += n - 1; } }
  align() { this.p = (this.p + 31) & ~31; }
}
/** LLVM bitstream → tree of blocks and records. */
function parseStream(b: Buffer): Block {
  const r = new Bits(b), info = new Map<number, AbbrevOp[][]>(), root: Block = { id: -1, recs: [], subs: [], seq: [] };
  const N = (v: V) => Number(v);
  const defAbbrev = (): AbbrevOp[] => { const n = N(r.vbr(5)), ops: AbbrevOp[] = []; for (let i = 0; i < n; i++) { if (r.read(1)) { const v = r.vbr(8); ops.push({ k: 'lit', v: N(v), big: typeof v === 'bigint' ? v : undefined }); continue; } const e = r.read(3); if (e === 1 || e === 2) { const w = N(r.vbr(5)); ops.push(w ? { k: e === 1 ? 'fixed' : 'vbr', v: w } : { k: 'lit', v: 0 }); } else ops.push({ k: e === 3 ? 'array' : e === 4 ? 'char6' : 'blob', v: 0 }); } return ops; };
  const scalar = (o: AbbrevOp): V => (o.k === 'lit' ? o.big ?? o.v : o.k === 'fixed' ? r.fixed(o.v) : o.k === 'vbr' ? r.vbr(o.v) : CH6.charCodeAt(r.read(6)));
  const block = (blk: Block, w: number, end: number, depth: number, abbrevs: AbbrevOp[][]) => {
    let cur = -1;
    while (r.p < end) {
      const id = r.read(w);
      if (id === 0) { r.align(); return; }
      if (id === 1) {
        const bid = N(r.vbr(8)), nw = N(r.vbr(4)); r.align(); const len = r.read(32), e = r.p + len * 32;
        if (depth > 12 || e > r.end + 32) throw new RangeError('block beyond the limits');
        const c: Block = { id: bid, recs: [], subs: [], seq: [] };
        if (bid === 0) blockInfo(nw, e); else block(c, nw, e, depth + 1, [...(info.get(bid) ?? [])]);
        r.p = e; blk.subs.push(c); blk.seq.push(c);
        continue;
      }
      if (id === 2) { abbrevs.push(defAbbrev()); continue; }
      const rec = record(id, abbrevs); blk.recs.push(rec); blk.seq.push(rec);
    }
    void cur;
  };
  const record = (id: number, abbrevs: AbbrevOp[][]): Rec => {
    if (id === 3) { const code = N(r.vbr(6)), n = N(r.vbr(6)), ops: V[] = []; for (let i = 0; i < n; i++) ops.push(r.vbr(6)); return { code, ops }; }
    const a = abbrevs[id - 4]; if (!a) throw new RangeError(`unknown abbreviation ${id}`);
    const vals: V[] = []; let blob: Buffer | undefined;
    for (let i = 0; i < a.length; i++) {
      const o = a[i];
      if (o.k === 'array') { const n = N(r.vbr(6)), e = a[++i]; if (e.k === 'char6') for (let k = 0; k < n; k++) vals.push(CH6.charCodeAt(r.read(6))); else for (let k = 0; k < n; k++) vals.push(scalar(e)); }
      else if (o.k === 'blob') { const n = N(r.vbr(6)); r.align(); blob = b.subarray(r.p >>> 3, (r.p >>> 3) + n); r.p += n * 8; r.align(); }
      else vals.push(scalar(o));
    }
    return { code: N(vals[0] ?? 0), ops: vals.slice(1), blob };
  };
  const blockInfo = (w: number, end: number) => { let cur = -1; const local: AbbrevOp[][] = []; while (r.p < end) { const id = r.read(w); if (id === 0) { r.align(); return; } if (id === 1) { r.vbr(8); r.vbr(4); r.align(); const len = r.read(32); r.p += len * 32; continue; } if (id === 2) { const a = defAbbrev(); if (cur >= 0) { const l = info.get(cur) ?? []; l.push(a); info.set(cur, l); } continue; } const rec = record(id, local); if (rec.code === 1) cur = N(rec.ops[0]); } };
  r.p = 32;
  while (r.p + 32 < r.end) {
    // Several modules in a row: skip the padding
    const id = r.read(2);
    if (id !== 1) break;
    const bid = N(r.vbr(8)), nw = N(r.vbr(4)); r.align(); const len = r.read(32), e = r.p + len * 32, c: Block = { id: bid, recs: [], subs: [], seq: [] };
    if (bid === 0) blockInfo(nw, e); else block(c, nw, e, 1, [...(info.get(bid) ?? [])]);
    r.p = e; root.subs.push(c);
  }
  return root;
}

interface Ty { k: string; w?: number; e?: number[]; name?: string; n?: number; va?: boolean; packed?: boolean; as?: number }
const str = (ops: V[]) => Buffer.from(ops.map(Number)).toString('utf8');
const LINK: Record<number, string> = { 1: 'weak ', 2: 'appending ', 3: 'internal ', 4: 'linkonce ', 5: 'dllimport ', 6: 'dllexport ', 7: 'extern_weak ', 8: 'common ', 9: 'private ', 10: 'weak_odr ', 11: 'linkonce_odr ', 12: 'available_externally ', 13: 'private ', 14: 'private ', 16: 'weak ', 17: 'weak_odr ', 18: 'linkonce ', 19: 'linkonce_odr ' };
const BIN = ['add', 'sub', 'mul', 'udiv', 'sdiv', 'urem', 'srem', 'shl', 'lshr', 'ashr', 'and', 'or', 'xor'], FBIN = ['fadd', 'fsub', 'fmul', 'udiv', 'fdiv', 'urem', 'frem'], CAST = ['trunc', 'zext', 'sext', 'fptoui', 'fptosi', 'uitofp', 'sitofp', 'fptrunc', 'fpext', 'ptrtoint', 'inttoptr', 'bitcast', 'addrspacecast'], FP = ['false', 'oeq', 'ogt', 'oge', 'olt', 'ole', 'one', 'ord', 'uno', 'ueq', 'ugt', 'uge', 'ult', 'ule', 'une', 'true'], IP = ['eq', 'ne', 'ugt', 'uge', 'ult', 'ule', 'sgt', 'sge', 'slt', 'sle'], RMW = ['xchg', 'add', 'sub', 'and', 'nand', 'or', 'xor', 'max', 'min', 'umax', 'umin', 'fadd', 'fsub', 'fmax', 'fmin', 'uinc_wrap', 'udec_wrap'], ORD = ['', 'unordered', 'monotonic', 'acquire', 'release', 'acq_rel', 'seq_cst'];
const CC: Record<number, string> = { 8: 'fastcc ', 9: 'coldcc ', 64: 'x86_stdcallcc ', 65: 'x86_fastcallcc ', 66: 'arm_apcscc ', 67: 'arm_aapcscc ', 70: 'x86_thiscallcc ', 79: 'win64cc ', 80: 'x86_vectorcallcc ', 71: 'ptx_kernel ', 72: 'ptx_device ', 75: 'spir_func ', 76: 'spir_kernel ', 91: 'amdgpu_kernel ' };

export interface LFunc { name: string; type: number; ret: string; params: string[]; proto: boolean; linkage: string; id: number; body?: Block; section?: string; line?: string; calls?: string[] }
export interface LGlobal { name: string; type: string; konst: boolean; linkage: string; id: number; init: number; decl: boolean }
export class LlvmModule {
  triple = ''; layout = ''; source = ''; ident = ''; epoch = -1; version = 0; asm = ''; sections: string[] = []; types: Ty[] = []; funcs: LFunc[] = []; globals: LGlobal[] = []; aliases: string[] = []; named: { name: string; nodes: number[] }[] = [];
  readonly notes: string[] = [];
  #vals: { t: number; s: string }[] = []; #md: any[] = []; #mdStr = 0; #kinds = new Map<number, string>(); #strtab: Buffer = Buffer.alloc(0); #mod!: Block; #cu: any[] = [];
  #globalCount = 0;
  constructor(raw: Buffer) {
    let b = raw;
    if (b.readUInt32LE(0) === 0x0b17c0de) b = b.subarray(b.readUInt32LE(8), b.readUInt32LE(8) + b.readUInt32LE(12));
    if (b.readUInt32LE(0) !== 0xdec04342) throw new Error('LLVM bitcode expected');
    const top = parseStream(Buffer.from(b));
    for (const s of top.subs) { if (s.id === 23 && s.recs[0]?.blob) this.#strtab = s.recs[0].blob; if (s.id === 13) { for (const r of s.recs) if (r.code === 1) this.ident = str(r.ops); else if (r.code === 2) this.epoch = Number(r.ops[0]); } }
    const m = top.subs.find((s) => s.id === 8);
    if (!m) throw new Error('Bitcode without a module');
    this.#mod = m;
    try { this.#module(m); } catch (e: any) { if (e instanceof TypeError || e instanceof RangeError) throw new Error('Inconsistent or truncated bitcode'); throw e; }
  }
  #name(o: V[]): [string, V[]] { if (this.version < 2) return ['', o]; const off = Number(o[0]), n = Number(o[1]); return [this.#strtab.toString('utf8', off, off + n), o.slice(2)]; }
  ty(i: number, d = 0): string { const t = this.types[i]; if (!t || d > 24) return `?${i}`; switch (t.k) { case 'int': return `i${t.w}`; case 'ptr': return t.e ? `${this.ty(t.e[0], d + 1)}${t.as ? ` addrspace(${t.as})` : ''}*` : `ptr${t.as ? ` addrspace(${t.as})` : ''}`; case 'array': return `[${t.n} x ${this.ty(t.e![0], d + 1)}]`; case 'vec': return `<${t.n} x ${this.ty(t.e![0], d + 1)}>`; case 'struct': return t.name ? `%${t.name}` : `${t.packed ? '<' : ''}{ ${t.e!.map((x) => this.ty(x, d + 1)).join(', ')} }${t.packed ? '>' : ''}`; case 'fn': return `${this.ty(t.e![0], d + 1)} (${[...t.e!.slice(1).map((x) => this.ty(x, d + 1)), ...(t.va ? ['...'] : [])].join(', ')})`; default: return t.k; } }
  structs(): string[] { return this.types.filter((t) => t.k === 'struct' && t.name).map((t) => `%${t.name} = type ${t.packed ? '<' : ''}{ ${t.e!.map((x) => this.ty(x)).join(', ')} }${t.packed ? '>' : ''}`); }
  #typesBlock(b: Block) {
    let nm = '';
    for (const r of b.recs) {
      const o = r.ops.map(Number), T = (t: Ty) => this.types.push(t);
      switch (r.code) { case 1: break; case 2: T({ k: 'void' }); break; case 3: T({ k: 'float' }); break; case 4: T({ k: 'double' }); break; case 5: T({ k: 'label' }); break; case 6: T({ k: 'struct', name: nm || 'opaque', e: [] }); nm = ''; break; case 7: T({ k: 'int', w: o[0] }); break; case 8: T({ k: 'ptr', e: [o[0]], as: o[1] }); break; case 9: T({ k: 'fn', va: !!o[0], e: o.slice(2) }); break; case 10: T({ k: 'half' }); break; case 11: T({ k: 'array', n: o[0], e: [o[1]] }); break; case 12: T({ k: 'vec', n: o[0], e: [o[1]] }); break; case 13: T({ k: 'x86_fp80' }); break; case 14: T({ k: 'fp128' }); break; case 15: T({ k: 'ppc_fp128' }); break; case 16: T({ k: 'metadata' }); break; case 17: T({ k: 'x86_mmx' }); break; case 18: T({ k: 'struct', packed: !!o[0], e: o.slice(1) }); break; case 19: nm = str(r.ops); break; case 20: T({ k: 'struct', packed: !!o[0], e: o.slice(1), name: nm }); nm = ''; break; case 21: T({ k: 'fn', va: !!o[0], e: o.slice(1) }); break; case 22: T({ k: 'token' }); break; case 23: T({ k: 'bfloat' }); break; case 24: T({ k: 'x86_amx' }); break; case 25: T({ k: 'ptr', as: o[0] }); break; case 26: T({ k: `target("${nm}")` }); nm = ''; break; default: T({ k: `type${r.code}` }); }
    }
  }
  #ptrType(t: number, as = 0): number { const op = this.types.findIndex((x) => x.k === 'ptr' && !x.e && (x.as ?? 0) === as); if (op >= 0) return op; const i = this.types.findIndex((x) => x.k === 'ptr' && x.e?.[0] === t && (x.as ?? 0) === as); if (i >= 0) return i; this.types.push({ k: 'ptr', e: this.types.some((x) => x.k === 'ptr' && x.e) ? [t] : undefined, as }); return this.types.length - 1; }
  #module(m: Block) {
    const vst = new Map<number, string>();
    for (const x of m.seq) {
      if ('subs' in x) { if (x.id === 17 || x.id === 10 || x.id === 9) { if (x.id === 17) this.#typesBlock(x); } else if (x.id === 22) { for (const r of x.recs) if (r.code === 6) this.#kinds.set(Number(r.ops[0]), str(r.ops.slice(1))); } continue; }
      switch (x.code) { case 1: this.version = Number(x.ops[0]); break; case 2: this.triple = str(x.ops); break; case 3: this.layout = str(x.ops); break; case 4: this.asm = str(x.ops); break; case 5: this.sections.push(str(x.ops)); break; case 16: this.source = str(x.ops); break; }
    }
    // Global values, in the order of the records
    for (const x of m.recs) {
      if (x.code === 7) { const [nm, o] = this.#name(x.ops), ex = Number(o[1]) & 2, t = Number(o[0]); const vt = ex ? t : this.types[t]?.e?.[0] ?? t, as = ex ? Number(o[1]) >> 2 : 0; this.globals.push({ name: nm, type: this.ty(vt), konst: !!(Number(o[1]) & 1), linkage: LINK[Number(o[3])] ?? '', id: this.#vals.length, init: Number(o[2]) - 1, decl: !Number(o[2]) }); this.#vals.push({ t: ex ? this.#ptrType(t, as) : t, s: `@${nm}` }); }
      else if (x.code === 8) { const [nm, o] = this.#name(x.ops); let ft = Number(o[0]); if (this.types[ft]?.k === 'ptr' && this.types[ft].e) ft = this.types[ft].e![0]; const t = this.types[ft]; this.funcs.push({ name: nm, type: ft, ret: this.ty(t?.e?.[0] ?? -1), params: (t?.e ?? []).slice(1).map((q) => this.ty(q)).concat(t?.va ? ['...'] : []), proto: !!Number(o[2]), linkage: LINK[Number(o[3])] ?? '', id: this.#vals.length, section: this.sections[Number(o[6]) - 1] }); this.#vals.push({ t: this.#ptrType(ft), s: `@${nm}` }); }
      else if (x.code === 14 || x.code === 9 || x.code === 18) { const [nm, o] = this.#name(x.ops); this.aliases.push(nm); this.#vals.push({ t: x.code === 9 ? Number(o[0]) : this.#ptrType(Number(o[0]), Number(o[1])), s: `@${nm}` }); }
    }
    this.#globalCount = this.#vals.length;
    for (const s of m.subs) if (s.id === 14) for (const r of s.recs) if (r.code === 1 || r.code === 3) vst.set(Number(r.ops[0]), r.code === 1 ? str(r.ops.slice(1)) : str(r.ops.slice(2)));
    if (vst.size) { for (const g of [...this.globals, ...this.funcs]) if (!g.name) { g.name = vst.get(g.id) ?? ''; this.#vals[g.id].s = `@${g.name}`; } for (let i = 0; i < this.#globalCount; i++) if (this.#vals[i].s === '@') this.#vals[i].s = `@${vst.get(i) ?? i}`; }
    for (let i = 0; i < this.#globalCount; i++) { const v = this.#vals[i]; if (/[^\w.$@-]/.test(v.s.slice(1))) v.s = `@"${v.s.slice(1).replace(/[^\x20-\x7e]/g, (c) => `\\${c.charCodeAt(0).toString(16).padStart(2, '0')}`)}"`; }
    for (const s of m.subs) { if (s.id === 11) this.#constants(s, this.#vals); else if (s.id === 15) this.#metadata(s); }
    const bodies = m.subs.filter((s) => s.id === 12), defs = this.funcs.filter((f) => !f.proto);
    defs.forEach((f, i) => { f.body = bodies[i]; });
    this.#debug();
  }
  #constants(b: Block, vals: { t: number; s: string }[]) {
    let cur = 0;
    const at = (i: number): string => { const v = vals[i]; return v ? (v.s.length > 4000 ? v.s.slice(0, 4000) + '…' : v.s) : `%v${i}`; }, tv = (i: number) => { const v = vals[i]; return v ? `${this.ty(v.t)} ${v.s}` : `%v${i}`; }, sv = (v: V): bigint => { const x = BigInt(v); return x & 1n ? (x === 1n ? -(1n << 63n) : -(x >> 1n)) : x >> 1n; };
    const start = vals.length, lazy: (() => void)[] = [];
    for (const r of b.recs) {
      const o = r.ops, n = o.map(Number);
      if (r.code === 1) { cur = n[0]; continue; }
      const t = this.types[cur] ?? { k: '?' }, me = { t: cur, s: '?' };
      vals.push(me);
      const set = (f: () => string) => lazy.push(() => { me.s = f(); });
      switch (r.code) {
        case 2: me.s = t.k === 'ptr' ? 'null' : t.k === 'int' ? (t.w === 1 ? 'false' : '0') : /^(float|double|half|bfloat)$/.test(t.k) ? '0.0' : 'zeroinitializer'; break;
        case 3: me.s = 'undef'; break; case 26: me.s = 'poison'; break;
        case 4: me.s = t.w === 1 ? (sv(o[0]) ? 'true' : 'false') : sv(o[0]).toString(); break;
        case 5: { let v = 0n; n.forEach((_x, i) => { v |= BigInt.asUintN(64, sv(o[i])) << BigInt(64 * i); }); me.s = BigInt.asIntN(t.w ?? 64, v).toString(); break; }
        case 6: me.s = this.#fp(t, o); break;
        case 7: set(() => { const e = t.k === 'struct' ? t.e! : []; const items = n.map((x, i) => `${vals[x] ? this.ty(vals[x].t) : this.ty(e[i] ?? t.e?.[0] ?? -1)} ${at(x)}`).join(', '); return t.k === 'struct' ? `{ ${items} }` : t.k === 'vec' ? `<${items}>` : `[${items}]`; }); break;
        case 8: case 9: me.s = `c"${Buffer.from(n).toString('latin1').replace(/[^\x20-\x21\x23-\x5b\x5d-\x7e]/g, (c) => `\\${c.charCodeAt(0).toString(16).padStart(2, '0')}`)}${r.code === 9 ? '\\00' : ''}"`; break;
        case 10: set(() => `${BIN[n[0]] ?? 'op' + n[0]} (${tv(n[1])}, ${tv(n[2])})`); break;
        case 11: set(() => `${CAST[n[0]] ?? 'cast'} (${tv(n[2])} to ${this.ty(cur)})`); break;
        case 12: case 20: case 24: case 31: case 32: set(() => { let i = 0, flags = r.code === 20 ? 'inbounds ' : '', pt = ''; if (r.code === 24) { pt = this.ty(n[i++]); flags = n[i++] & 1 ? 'inbounds ' : ''; } else if (r.code === 31 || r.code === 32) { pt = this.ty(n[i++]); flags = n[i++] & 1 ? 'inbounds ' : ''; if (r.code === 31) i += 0; } else if (n.length & 1) pt = this.ty(n[i++]); const a: string[] = []; for (; i + 1 < n.length; i += 2) a.push(`${this.ty(n[i])} ${at(n[i + 1])}`); return `getelementptr ${flags}(${pt ? pt + ', ' : ''}${a.join(', ')})`; }); break;
        case 13: set(() => `select (${tv(n[0])}, ${tv(n[1])}, ${tv(n[2])})`); break;
        case 17: set(() => `${n[3] >= 32 ? 'icmp ' + IP[n[3] - 32] : 'fcmp ' + FP[n[3]]} (${this.ty(n[0])} ${at(n[1])}, ${at(n[2])})`); break;
        case 21: set(() => `blockaddress(${at(n[1])}, %bb${n[2]})`); break;
        case 22: { const et = this.types[t.e?.[0] ?? -1], one = (v: V): string => (et?.k === 'int' ? BigInt.asIntN(et.w!, BigInt(v)).toString() : et ? this.#fp(et, [v]) : String(v)); if (t.k === 'array' && et?.k === 'int' && et.w === 8) { const bf = Buffer.from(n); me.s = `c"${bf.toString('latin1').replace(/[^\x20-\x21\x23-\x5b\x5d-\x7e]/g, (c) => `\\${c.charCodeAt(0).toString(16).padStart(2, '0')}`)}"`; } else me.s = `${t.k === 'vec' ? '<' : '['}${o.map((v) => `${this.ty(t.e?.[0] ?? -1)} ${one(v)}`).join(', ')}${t.k === 'vec' ? '>' : ']'}`; break; }
        case 18: case 23: case 28: case 30: { let i = r.code === 30 ? 1 : 0; i++; const al = n[i++], s = Buffer.from(n.slice(i, i + al)).toString('latin1'); i += al; const cl = n[i++], c = Buffer.from(n.slice(i, i + cl)).toString('latin1');
          // Like LLVM text: quote, backslash and non-printable bytes as \XX
          const q = (x: string) => x.replace(/[^\x20-\x21\x23-\x5b\x5d-\x7e]/g, (ch) => `\\${ch.charCodeAt(0).toString(16).padStart(2, '0')}`);
          me.s = `asm "${q(s)}", "${q(c)}"`; break; }
        default: me.s = `constexpr_${r.code}`;
      }
    }
    for (const f of lazy) f();
    void start;
  }
  #fp(t: Ty, o: V[]): string { const b = Buffer.alloc(8); if (t.k === 'float') { b.writeUInt32LE(Number(BigInt.asUintN(32, BigInt(o[0])))); return fmtF(b.readFloatLE(0), true); } if (t.k === 'double') { b.writeBigUInt64LE(BigInt.asUintN(64, BigInt(o[0]))); return fmtF(b.readDoubleLE(0)); } if (t.k === 'half') { const h = Number(o[0]), e = (h >> 10) & 31, m = h & 1023, s = h & 0x8000 ? -1 : 1; return e === 31 ? `0xH${h.toString(16)}` : fmtF(s * (e ? 2 ** (e - 15) * (1 + m / 1024) : 2 ** -14 * (m / 1024))); } return `0x${o.map((x) => BigInt(x).toString(16)).join('_')}`; }
  #metadata(b: Block) {
    for (const r of b.recs) {
      const n = () => r.ops.map(Number);
      if (r.code === 35 && r.blob) { const [cnt, off] = n(), bits = new Bits(Buffer.from(r.blob.subarray(0, off))), ch = r.blob.subarray(off); let p = 0; for (let i = 0; i < cnt; i++) { const l = Number(bits.vbr(6)); this.#md.push({ s: ch.toString('utf8', p, p + l) }); p += l; } this.#mdStr = this.#md.length; }
      else if (r.code === 1) this.#md.push({ s: str(r.ops) });
      else if (r.code === 4) this.named.push({ name: str(r.ops), nodes: [] });
      else if (r.code === 10) { const l = this.named[this.named.length - 1]; if (l) l.nodes = n(); }
      else if (r.code === 6) this.#kinds.set(Number(r.ops[0]), str(r.ops.slice(1)));
      else if ([36, 38, 39, 11].includes(r.code)) continue;
      else this.#md.push({ c: r.code, o: r.ops });
    }
    void this.#mdStr;
  }
  #mstr(i: number): string { return i > 0 ? this.#md[i - 1]?.s ?? '' : ''; }
  #debug() {
    const by = new Map<string, LFunc>(this.funcs.map((f) => [f.name, f]));
    const fileOf = (i: number): string => { const f = this.#md[i - 1]; return f?.c === 16 ? this.#mstr(Number(f.o[1])) : ''; };
    for (const m of this.#md) {
      if (m.c === 20) this.#cu.push({ producer: this.#mstr(Number(m.o[3])), file: fileOf(Number(m.o[2])), language: Number(m.o[1]) });
      else if (m.c === 21) { const o = m.o.map(Number), nm = this.#mstr(o[2]), ln = this.#mstr(o[3]), f = by.get(ln) ?? by.get(nm); if (f && !f.line) f.line = `${fileOf(o[4])}:${o[5]}${ln && nm && ln !== nm ? ` ${nm}` : ''}`; }
    }
  }
  /** Metadata rendered as text, over a few levels. */
  mdText(i: number, d = 0): any { const m = this.#md[i]; if (!m) return null; if (m.s !== undefined) return m.s; if (m.c === 2) { const v = this.#vals[Number(m.o[1])]; return v ? `${this.ty(v.t)} ${v.s}` : '?'; } if (m.c === 3 || m.c === 5 || m.c === 8) return d > 5 ? '…' : m.o.map((x: V) => (Number(x) ? this.mdText(Number(x) - 1, d + 1) : null)); return `(metadata ${m.c})`; }
  overview(): any {
    const defs = this.funcs.filter((f) => !f.proto), dx = this.named.filter((n) => /^(dx\.|air\.|llvm\.ident|llvm\.module\.flags|nvvm|opencl|spirv)/.test(n.name));
    return { format: 'LLVM bitcode', target: this.triple, source: this.source || undefined, producer: this.ident || undefined, version: this.version, layout: this.layout || undefined, functions: defs.length, declarations: this.funcs.length - defs.length, globals: this.globals.length, alias: this.aliases.length || undefined, types: this.types.length, structures: this.types.filter((t) => t.k === 'struct' && t.name).length, units: cutList(this.#cu, 50), global_assembly: this.asm ? cutText(this.asm, 2000) : undefined, sections: this.sections.length ? this.sections : undefined, named_metadata: cutList(this.named.map((n) => n.name), 100), ...(dx.length ? { details: Object.fromEntries([...dx.slice(0, 24).map((n): [string, unknown] => [n.name, cutList(n.nodes.map((x) => this.mdText(x)), 40)]), ...(dx.length > 24 ? [[`(${dx.length - 24} more named metadata)`, 'not detailed'] as [string, unknown]] : [])]) } : {}) };
  }
  globalText(g: LGlobal): string { const v = g.init >= 0 ? this.#vals[g.init] : undefined; return `${this.#vals[g.id].s} = ${g.decl ? 'external ' : g.linkage}${g.konst ? 'constant' : 'global'} ${g.type}${v ? ` ${v.s}` : ''}`; }
  /** Intermediate code of a function. */
  func(f: LFunc): string { try { return this.#func(f); } catch (e: any) { return `; ${f.name}: unreadable code (${e.message})`; } }
  #func(f: LFunc): string {
    const ft = this.types[f.type], ps = (ft?.e ?? []).slice(1), sig = `${f.linkage}${this.ty(ft?.e?.[0] ?? -1)} ${this.#vals[f.id].s}`;
    if (!f.body) return `declare ${sig}(${f.params.join(', ')})`;
    const vals = this.#vals.slice(), lines: string[] = [], names = new Map<number, string>(), bbn = new Map<number, string>();
    let k = 0;
    const arg0 = vals.length;
    for (const p of ps) vals.push({ t: p, s: `%${k++}` });
    const vs = f.body.subs.find((s) => s.id === 14);
    if (vs) for (const r of vs.recs) { if (r.code === 1) names.set(Number(r.ops[0]), str(r.ops.slice(1))); else if (r.code === 2) bbn.set(Number(r.ops[0]), str(r.ops.slice(1))); }
    for (let i = 0; i < ps.length; i++) { const nm = names.get(arg0 + i); if (nm) vals[arg0 + i].s = `%${nm}`; }
    for (const s of f.body.subs) if (s.id === 11) this.#constants(s, vals);
    const rel = this.version >= 1, fwd = new Map<number, string>(), fwdT = new Map<number, number>(), calls = new Set<string>();
    const BB = (i: number) => `%${bbn.get(i) ?? 'bb' + i}`, label = (i: number) => bbn.get(i) ?? 'bb' + i;
    const abs = (v: V): number => (rel ? (vals.length - Number(v)) >>> 0 : Number(v)), absS = (v: V): number => { const x = BigInt(v), s = Number(x & 1n ? -(x >> 1n) : x >> 1n); return rel ? vals.length - s : s; };
    const at = (i: number): string => vals[i]?.s ?? fwd.get(i) ?? (() => { const nm = names.get(i) ? `%${names.get(i)}` : `%f${i}`; fwd.set(i, nm); return nm; })();
    const ty = (i: number): number => vals[i]?.t ?? fwdT.get(i) ?? -1;
    let bb = 0, open = false, dbg = '';
    const T = this.types, isFp = (t: number): boolean => { const x = T[t]; return /^(float|double|half|bfloat|fp128|x86_fp80)$/.test(x?.k ?? '') || (x?.k === 'vec' && isFp(x.e![0])); };
    const result = (t: number, s: string) => { const i = vals.length, nm = names.get(i) ? `%${names.get(i)}` : fwd.get(i) ?? `%${k++}`; vals.push({ t, s: nm }); line(`${nm} = ${s}`); };
    const line = (s: string) => { if (!open) { lines.push(`${label(bb)}:`); open = true; } lines.push(`  ${s}`); };
    const term = (s: string) => { line(s); bb++; open = false; };
    const i1 = () => T.findIndex((t) => t.k === 'int' && t.w === 1);
    for (const r of f.body.recs) {
      const o = r.ops; let p = 0;
      const pair = (): number => { const i = abs(o[p++]); if (i >= vals.length) fwdT.set(i, Number(o[p++])); return i; }, val = (): number => abs(o[p++]), tp = (i: number) => `${this.ty(ty(i))} ${at(i)}`, N = () => Number(o[p++] ?? 0);
      dbg = '';
      try {
        switch (r.code) {
          case 1: break;
          case 2: { const a = pair(), b = val(), op = N(), fl = N(), fp = isFp(ty(a)); result(ty(a), `${(fp ? FBIN : BIN)[op] ?? 'op' + op}${!fp && op <= 2 && fl ? `${fl & 1 ? ' nuw' : ''}${fl & 2 ? ' nsw' : ''}` : !fp && (op === 3 || op === 4 || op === 8 || op === 9) && fl & 1 ? ' exact' : fp && fl ? ' fast' : ''} ${tp(a)}, ${at(b)}`); break; }
          case 56: { const a = pair(); N(); result(ty(a), `fneg ${tp(a)}`); break; }
          case 3: { const a = pair(), t = N(), c = N(); result(t, `${CAST[c] ?? 'cast' + c} ${tp(a)} to ${this.ty(t)}`); break; }
          case 43: case 4: case 30: { let fl = '', et = -1; if (r.code === 43) { const x = N(); fl = x & 1 ? 'inbounds ' : ''; et = N(); } else fl = r.code === 30 ? 'inbounds ' : ''; const a: number[] = []; while (p < o.length) a.push(pair()); const bt = ty(a[0]), as = T[bt]?.as ?? 0; let cur = et >= 0 ? et : T[bt]?.e?.[0] ?? -1; for (const x of a.slice(2)) { const q = T[cur]; cur = q?.k === 'struct' ? q.e![Number(vals[x]?.s ?? 0)] ?? -1 : q?.e?.[0] ?? -1; } result(T[bt]?.k === 'vec' ? bt : this.#ptrType(cur, as), `getelementptr ${fl}${et >= 0 ? this.ty(et) + ', ' : ''}${a.map(tp).join(', ')}`); break; }
          case 5: case 29: { const a = pair(), b = val(), c = r.code === 29 ? pair() : val(); result(ty(a), `select ${tp(c)}, ${tp(a)}, ${this.ty(ty(a))} ${at(b)}`); break; }
          case 6: { const a = pair(), b = pair(); result(T[ty(a)]?.e?.[0] ?? -1, `extractelement ${tp(a)}, ${tp(b)}`); break; }
          case 7: { const a = pair(), b = val(), c = pair(); result(ty(a), `insertelement ${tp(a)}, ${this.ty(T[ty(a)]?.e?.[0] ?? -1)} ${at(b)}, ${tp(c)}`); break; }
          case 8: { const a = pair(), b = val(), c = pair(); result(ty(a), `shufflevector ${tp(a)}, ${at(b)}, ${tp(c)}`); break; }
          case 9: case 28: { const a = pair(), b = val(), c = N(); const vt = T[ty(a)]; let rt = i1(); if (vt?.k === 'vec') { rt = T.findIndex((t) => t.k === 'vec' && t.n === vt.n && T[t.e![0]]?.w === 1); if (rt < 0) { T.push({ k: 'vec', n: vt.n, e: [i1() >= 0 ? i1() : T.push({ k: 'int', w: 1 }) - 1] }); rt = T.length - 1; } } result(rt, `${c >= 32 ? 'icmp ' + (IP[c - 32] ?? c) : 'fcmp ' + (FP[c] ?? c)} ${tp(a)}, ${at(b)}`); break; }
          case 10: term(o.length ? `ret ${[...(function* () { while (p < o.length) yield tp(pair()); })()].join(', ')}` : 'ret void'); break;
          case 11: if (o.length === 1) term(`br ${BB(N())}`); else { const a = N(), b = N(), c = val(); term(`br i1 ${at(c)}, ${BB(a)}, ${BB(b)}`); } break;
          case 12: { const t = N(), c = val(), d = N(), cs: string[] = []; while (p + 1 < o.length) { const v = N(), x = N(); cs.push(`${this.ty(t)} ${at(v)}, ${BB(x)}`); } term(`switch ${this.ty(t)} ${at(c)}, ${BB(d)} [ ${cs.join('  ')} ]`); break; }
          case 31: { const t = N(), c = val(); void t; const l: string[] = []; while (p < o.length) l.push(BB(N())); term(`indirectbr ${at(c)}, [${l.join(', ')}]`); break; }
          case 13: case 34: case 57: {
            N(); const cc = N(); let nb = 0, ub = 0, ex = -1;
            if (r.code === 13) { nb = N(); ub = N(); if (cc & (1 << 13)) ex = N(); } else if (r.code === 34) { if (cc & (1 << 17)) N(); if (cc & (1 << 15)) ex = N(); } else { nb = N(); const cnt = N(); for (let i = 0; i < cnt; i++) N(); if (cc & (1 << 18)) ex = N(); }
            const fnv = pair(); let t = ex >= 0 ? T[ex] : T[T[ty(fnv)]?.e?.[0] ?? -1];
            if (!t || t.k !== 'fn') { const g = this.funcs.find((q) => q.id === fnv); t = g ? T[g.type] : t; }
            const args: string[] = [], pt = t?.e?.slice(1) ?? [];
            for (const q of pt) { if (T[q]?.k === 'label') { args.push(`label ${BB(N())}`); continue; } if (T[q]?.k === 'metadata') { const v = rel ? (vals.length - N()) >>> 0 : N(); args.push(`metadata !${v}`); continue; } if (p >= o.length) break; args.push(`${this.ty(q)} ${at(val())}`); }
            if (t?.va) while (p < o.length) args.push(tp(pair()));
            const rt = t?.e?.[0] ?? -1, conv = CC[(cc >> (r.code === 34 ? 1 : 0)) & 0x3ff] ?? '', txt = `${r.code === 13 ? 'invoke' : r.code === 57 ? 'callbr' : (r.code === 34 && cc & 1 ? 'tail call' : 'call')} ${conv}${t?.va ? this.ty(T.indexOf(t)) : this.ty(rt)} ${at(fnv)}(${args.join(', ')})${r.code === 34 ? '' : ` to ${BB(nb)}${r.code === 13 ? ` unwind ${BB(ub)}` : ''}`}`;
            calls.add(at(fnv));
            if (rt >= 0 && T[rt]?.k !== 'void') { result(rt, txt); } else line(txt);
            if (r.code !== 34) { bb++; open = false; }
            break;
          }
          case 15: term('unreachable'); break;
          case 16: { const t = N(), l: string[] = []; const n = (o.length - 1) >> 1; for (let i = 0; i < n; i++) { const v = absS(o[p++]), x = N(); l.push(`[ ${at(v)}, ${BB(x)} ]`); } result(t, `phi ${this.ty(t)} ${l.join(', ')}`); break; }
          case 19: { const t = N(), ot = N(), n = N(), fl = N(), ex = !!(fl & 64); void ot; const et = ex ? t : T[t]?.e?.[0] ?? t; result(ex ? this.#ptrType(t) : t, `alloca ${this.ty(et)}${vals[n]?.s && vals[n].s !== '1' ? `, ${this.ty(ty(n))} ${at(n)}` : ''}${(fl & 31) ? `, align ${2 ** ((fl & 31) - 1)}` : ''}`); break; }
          case 20: case 41: { const a = pair(); let t = -1; if (o.length - p >= (r.code === 41 ? 5 : 3)) t = N(); const al = N(), vol = N(); if (t < 0) t = T[ty(a)]?.e?.[0] ?? -1; result(t, `load ${r.code === 41 ? 'atomic ' : ''}${vol ? 'volatile ' : ''}${this.ty(t)}, ${tp(a)}${r.code === 41 ? ` ${ORD[N()] ?? ''}` : ''}${al ? `, align ${2 ** (al - 1)}` : ''}`); break; }
          case 44: case 45: case 24: { const a = pair(), b = r.code === 24 ? val() : pair(), al = N(), vol = N(); line(`store ${r.code === 45 ? 'atomic ' : ''}${vol ? 'volatile ' : ''}${tp(b)}, ${tp(a)}${r.code === 45 ? ` ${ORD[N()] ?? ''}` : ''}${al ? `, align ${2 ** (al - 1)}` : ''}`); break; }
          case 26: { const a = pair(), ix: number[] = []; while (p < o.length) ix.push(N()); let t = ty(a); for (const x of ix) t = T[t]?.k === 'struct' ? T[t].e![x] ?? -1 : T[t]?.e?.[0] ?? -1; result(t, `extractvalue ${tp(a)}, ${ix.join(', ')}`); break; }
          case 27: { const a = pair(), b = pair(), ix: number[] = []; while (p < o.length) ix.push(N()); result(ty(a), `insertvalue ${tp(a)}, ${tp(b)}, ${ix.join(', ')}`); break; }
          case 36: { const od = N(); line(`fence ${ORD[od] ?? od}`); break; }
          case 46: case 37: { const a = pair(), c = r.code === 46 ? pair() : val(), n = val(), vol = N(), so = N(); void so; const t = T.findIndex((x) => x.k === 'struct' && x.e!.length === 2 && x.e![0] === ty(c) && T[x.e![1]]?.w === 1); result(t, `cmpxchg ${vol ? 'volatile ' : ''}${tp(a)}, ${tp(c)}, ${this.ty(ty(c))} ${at(n)} ${ORD[so] ?? ''}`); break; }
          case 59: case 38: { const a = pair(), v = r.code === 59 ? pair() : val(), op = N(), vol = N(), od = N(); result(ty(v), `atomicrmw ${vol ? 'volatile ' : ''}${RMW[op] ?? op} ${tp(a)}, ${tp(v)} ${ORD[od] ?? ''}`); break; }
          case 39: term(`resume ${tp(pair())}`); break;
          case 40: case 47: { const t = N(); if (r.code === 40) pair(); const cl = N(), n = N(), l: string[] = cl ? ['cleanup'] : []; for (let i = 0; i < n; i++) { const kd = N(); l.push(`${kd ? 'filter' : 'catch'} ${tp(pair())}`); } result(t, `landingpad ${this.ty(t)} ${l.join(' ')}`); break; }
          case 48: { const a = val(); term(`cleanupret from ${at(a)} ${p < o.length ? `unwind ${BB(N())}` : 'unwind to caller'}`); break; }
          case 49: { const a = val(); term(`catchret from ${at(a)} to ${BB(N())}`); break; }
          case 50: case 51: { const a = val(), n = N(), l: string[] = []; for (let i = 0; i < n; i++) l.push(tp(pair())); result(T.findIndex((x) => x.k === 'token'), `${r.code === 50 ? 'catchpad' : 'cleanuppad'} within ${at(a) === '%f' ? 'none' : at(a)} [${l.join(', ')}]`); break; }
          case 52: { const a = val(), n = N(), l: string[] = []; for (let i = 0; i < n; i++) l.push(BB(N())); const s = `catchswitch within ${at(a)} [${l.join(', ')}] unwind ${p < o.length ? BB(N()) : 'to caller'}`; result(T.findIndex((x) => x.k === 'token'), s); bb++; open = false; break; }
          case 23: { const t = N(), v = val(), rt = N(); void t; result(rt, `va_arg ${at(v)}, ${this.ty(rt)}`); break; }
          case 58: { const a = pair(); result(ty(a), `freeze ${tp(a)}`); break; }
          case 35: dbg = `; line ${Number(o[0])}${Number(o[1]) ? ':' + Number(o[1]) : ''}`; if (lines.length && !lines[lines.length - 1].includes('; line')) lines[lines.length - 1] += `  ${dbg}`; break;
          case 33: case 55: case 60: case 61: case 62: case 63: case 64: case 65: break;
          default: line(`; record ${r.code} [${o.map(String).join(', ')}]`);
        }
      } catch (e: any) { line(`; record ${r.code} unreadable: ${e.message}`); }
    }
    f.calls = [...calls];
    return `define ${sig}(${ps.map((t, i) => `${this.ty(t)} ${vals[arg0 + i].s}`).concat(ft?.va ? ['...'] : []).join(', ')})${f.section ? ` section "${f.section}"` : ''} {${f.line ? ` ; ${f.line}` : ''}\n${lines.join('\n')}\n}`;
  }
  /** Whole module. */
  text(max = 5000): string { const o = [`; source: ${this.source}`, `target datalayout = "${this.layout}"`, `target triple = "${this.triple}"`, '', ...this.structs(), '', ...this.globals.map((g) => this.globalText(g)), '']; let n = 0; for (const f of this.funcs) { if (n++ >= max) { o.push(`; … ${this.funcs.length - max} more functions`); break; } o.push(this.func(f), ''); } return o.join('\n'); }
}
const fmtF = (v: number, single = false): string => (Number.isNaN(v) ? 'nan' : !Number.isFinite(v) ? (v < 0 ? '-inf' : 'inf') : Number.isInteger(v) && Math.abs(v) < 1e15 ? v.toFixed(1) : single ? String(Number(v.toPrecision(9))) : String(v));

/** Bitcode present in a file: raw, wrapped, .llvmbc section, DXIL container, Metal library. */
export function findBitcode(b: Buffer): { name: string; data: Buffer }[] {
  const out: { name: string; data: Buffer }[] = [], at = (o: number, name: string, end = b.length) => { const s = b.subarray(o, end); out.push({ name, data: s }); };
  if (b.length > 4 && (b.readUInt32LE(0) === 0xdec04342 || b.readUInt32LE(0) === 0x0b17c0de)) { at(0, 'module'); return out; }
  const r = new Bin(b);
  for (let p = b.indexOf('BC\xc0\xde', 0, 'latin1'), n = 0; p >= 0 && n < 4000; p = b.indexOf('BC\xc0\xde', p + 4, 'latin1'), n++) {
    let size = b.length - p;
    // Real size: sequence of top-level blocks
    try { let q = p + 4; while (q + 12 <= b.length) { const w = r.u32(q); if ((w & 3) !== 1) break; const id = (w >>> 2) & 255; if (id > 30) break; const n2 = r.u32(q + 4); if (q + 8 + n2 * 4 > b.length) break; q += 8 + n2 * 4; } size = q - p; } catch { /* end of file */ }
    if (size >= 64) { out.push({ name: `module_${p.toString(16)}`, data: b.subarray(p, p + size) }); p += size - 4; }
  }
  return out;
}
