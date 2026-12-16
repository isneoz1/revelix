// Hermes bytecode (React Native): functions, strings, disassembly and pseudo-JavaScript.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { enginesDir } from '../util/paths.ts';
import { structureRegisters, type RBlock, type RIns } from './regvm.ts';
import type { TryRegion } from './structure.ts';

let T: { table: [string, string, string][]; versions: Record<string, number[]> } | undefined;
interface Op { name: string; types: string[]; size: number; str: number[]; fn: number[]; big: number[] }
const SZ: Record<string, number> = { Reg8: 1, UInt8: 1, Addr8: 1, UInt16: 2, Reg32: 4, UInt32: 4, Imm32: 4, Addr32: 4, Double: 8 };
/**
 * Regular expression literal: “/” escaped only outside a class and if it is not escaped already, line ends
 *  written \n, empty pattern (?:) — like RegExp.prototype.toString.
 */
export function regexLiteral(src: string, flags: string): string {
  let o = '', esc = false, cls = false;
  for (const ch of src) {
    if (esc) { o += ch === '\n' ? 'n' : ch === '\r' ? 'r' : ch; esc = false; continue; }
    if (ch === '\\') { o += ch; esc = true; continue; }
    if (ch === '[') cls = true; else if (ch === ']') cls = false;
    o += ch === '/' && !cls ? '\\/' : ch === '\n' ? '\\n' : ch === '\r' ? '\\r' : ch === '\u2028' ? '\\u2028' : ch === '\u2029' ? '\\u2029' : ch;
  }
  return `/${o || '(?:)'}/${flags}`;
}
/** Object of a member expression, split at the earliest place: “a.b.c” gives “a.b”, “a[x]” gives “a” (scans from the end). */
function memberObject(c: string): string | undefined {
  let e = c.length;
  while (e > 0 && /[\w$]/.test(c[e - 1])) e--;
  const dot = e < c.length && e > 0 && c[e - 1] === '.' ? e - 1 : -1;
  let br = -1;
  if (c.endsWith(']')) { br = c.indexOf('[', c.lastIndexOf(']', c.length - 2) + 1); if (br >= c.length - 1) br = -1; }
  const i = dot < 0 ? br : br < 0 ? dot : Math.min(dot, br);
  return i < 0 ? undefined : c.slice(0, i);
}
function opsFor(v: number): { ops: Op[]; used: number } {
  T ??= JSON.parse(readFileSync(join(enginesDir(), 'types', 'hermes-opcodes.json'), 'utf8'));
  const l = Object.keys(T!.versions).map(Number).sort((a, b) => a - b), used = l.includes(v) ? v : l.filter((x) => x <= v && (v > 96 || x !== 90)).pop() ?? l[0];
  return { used, ops: T!.versions[used].map((i) => { const [name, t, m] = T!.table[i], types = t ? t.split(',') : []; const g = (k: string) => m.split(' ').filter((x) => x.endsWith(k)).map((x) => parseInt(x) - 1); return { name, types, size: 1 + types.reduce((s, x) => s + (SZ[x] ?? 0), 0), str: g('s'), fn: g('f'), big: g('b') }; }) };
}
export interface HFunc { id: number; name: string; params: number; frame: number; off: number; size: number; info: number; env: number; strict: boolean; exc: boolean; kind: number }
export interface HIns { pc: number; op: Op; a: number[]; code: number }

export class Hermes {
  readonly b: Buffer; version = 0; opVersion = 0; hash = ''; globalId = 0; funcs: HFunc[] = []; strings: string[] = []; /** Position of each string in the file, and those stored as UTF-16. */ stringAt: number[] = []; wide = new Set<number>(); identifiers = new Set<number>(); header: Record<string, number> = {}; warnings: string[] = []; #ops: Op[]; #arr = 0; #okey = 0; #oval = 0; #big: string[] = []; #shape = 0;
  constructor(b: Buffer) {
    this.b = b;
    if (b.length < 128 || b.readBigUInt64LE(0) !== 0x1f1903c103bc1fc6n) throw new Error('Hermes signature missing');
    this.version = b.readUInt32LE(8);
    const o = opsFor(this.version);
    this.#ops = o.ops; this.opVersion = o.used;
    if (o.used !== this.version) this.warnings.push(`opcode table ${o.used} used for version ${this.version}`);
    this.hash = b.toString('hex', 12, 32);
    const V = this.version, names = ['fileLength', 'globalCodeIndex', 'functionCount', 'stringKindCount', 'identifierCount', 'stringCount', 'overflowStringCount', 'stringStorageSize', ...(V >= 87 ? ['bigIntCount', 'bigIntStorageSize'] : []), 'regExpCount', 'regExpStorageSize', ...(V >= 97 ? ['literalValueBufferSize', 'objKeyBufferSize', 'objShapeTableCount', ...(V >= 98 ? ['numStringSwitchImms'] : [])] : ['arrayBufferSize', 'objKeyBufferSize', 'objValueBufferSize']), 'segmentID', 'cjsModuleCount', ...(V >= 84 ? ['functionSourceCount'] : []), 'debugInfoOffset'];
    names.forEach((n, i) => { this.header[n] = b.readUInt32LE(32 + i * 4); });
    const h = this.header;
    this.globalId = h.globalCodeIndex;
    let p = 128;
    const al = () => { p = (p + 3) & ~3; };
    const smallSize = V >= 97 ? 12 : 16, fhAt = p;
    p += h.functionCount * smallSize; al();
    const kinds: { kind: number; n: number }[] = [];
    for (let i = 0; i < h.stringKindCount; i++, p += 4) { const x = b.readUInt32LE(p); kinds.push({ n: x & 0x7fffffff, kind: x >>> 31 }); }
    al(); p += h.identifierCount * 4; al();
    const small = p; p += h.stringCount * 4; al();
    const over = p; p += h.overflowStringCount * 8; al();
    const store = p; p += h.stringStorageSize; al();
    if (V >= 97) { this.#arr = p; p += h.literalValueBufferSize; al(); this.#okey = p; p += h.objKeyBufferSize; al(); this.#shape = p; p += h.objShapeTableCount * 8; al(); }
    else { this.#arr = p; p += h.arrayBufferSize; al(); this.#okey = p; p += h.objKeyBufferSize; al(); this.#oval = p; p += h.objValueBufferSize; al(); }
    if (V >= 87) { const bt = p; p += h.bigIntCount * 8; al(); const bs = p; for (let i = 0; i < h.bigIntCount && i < 100000; i++) { const off = b.readUInt32LE(bt + i * 8), len = b.readUInt32LE(bt + i * 8 + 4); let v = 0n; for (let k = len - 1; k >= 0; k--) v = (v << 8n) | BigInt(b[bs + off + k] ?? 0); if (len && b[bs + off + len - 1] & 0x80) v -= 1n << BigInt(8 * len); this.#big.push(v + 'n'); } }
    let si = 0;
    for (const k of kinds) { for (let i = 0; i < k.n; i++) { if (k.kind) this.identifiers.add(si); si++; } }
    for (let i = 0; i < h.stringCount; i++) {
      const x = b.readUInt32LE(small + i * 4), u16 = x & 1;
      let off = (x >>> 1) & 0x7fffff, len = x >>> 24;
      if (len === 0xff) { len = b.readUInt32LE(over + off * 8 + 4); off = b.readUInt32LE(over + off * 8); }
      this.stringAt.push(store + off); if (u16) this.wide.add(i);
      this.strings.push(u16 ? b.toString('utf16le', store + off, store + off + len * 2) : b.toString('latin1', store + off, store + off + len));
    }
    for (let i = 0; i < h.functionCount; i++) {
      const q = fhAt + i * smallSize;
      let f: HFunc;
      if (V >= 97) {
        const w1 = b.readUInt32LE(q), w2 = b.readUInt32LE(q + 4), fl = b[q + 11];
        if (fl & 0x20) { const L = (((w2 >>> 14) & 0xff) * 0x1000000) + (w1 & 0xffffff); const u = (k: number) => b.readUInt32LE(L + k * 4); f = { id: i, off: u(0), params: u(1), size: u(3), name: this.strings[u(4)] ?? '', frame: u(7), info: 0, env: 0, strict: !!(fl & 4), exc: !!(fl & 8), kind: fl >> 6 }; const lf = b[L + 32 + 3]; void lf; }
        else f = { id: i, off: w1 & 0x1ffffff, params: (w1 >>> 25) & 31, size: w2 & 0x3fff, name: this.strings[(w2 >>> 14) & 0xff] ?? '', frame: b[q + 8], info: 0, env: 0, strict: !!(fl & 4), exc: !!(fl & 8), kind: fl >> 6 };
      } else {
        const w1 = b.readUInt32LE(q), w2 = b.readUInt32LE(q + 4), w3 = b.readUInt32LE(q + 8), fl = b[q + 15];
        if (fl & 0x20) { const L = ((w3 & 0x1ffffff) * 65536) + (w1 & 0xffff); const u = (k: number) => b.readUInt32LE(L + k * 4); f = { id: i, off: u(0), params: u(1), size: u(2), name: this.strings[u(3)] ?? '', info: u(4), frame: u(5), env: u(6), strict: !!(fl & 4), exc: !!(fl & 8), kind: 0 }; }
        else f = { id: i, off: w1 & 0x1ffffff, params: w1 >>> 25, size: w2 & 0x7fff, name: this.strings[w2 >>> 15] ?? '', info: w3 & 0x1ffffff, frame: w3 >>> 25, env: b[q + 12], strict: !!(fl & 4), exc: !!(fl & 8), kind: 0 };
      }
      this.funcs.push(f);
    }
  }
  handlers(f: HFunc): { start: number; end: number; target: number }[] {
    if (!f.exc || !f.info) return [];
    let p = (f.info + 3) & ~3;
    if (this.version >= 97) return [];
    const n = this.b.readUInt32LE(p); p += 4;
    if (n > 10000) return [];
    return Array.from({ length: n }, (_, i) => ({ start: this.b.readUInt32LE(p + i * 12), end: this.b.readUInt32LE(p + i * 12 + 4), target: this.b.readUInt32LE(p + i * 12 + 8) }));
  }
  *ins(f: HFunc): Generator<HIns> {
    for (let p = f.off, e = f.off + f.size; p < e;) {
      const code = this.b[p], op = this.#ops[code];
      if (!op) throw new Error(`unknown opcode ${code} at ${p - f.off}`);
      const a: number[] = [];
      let q = p + 1;
      for (const t of op.types) { a.push(t === 'Addr8' ? this.b.readInt8(q) : t === 'Addr32' || t === 'Imm32' ? this.b.readInt32LE(q) : t === 'Double' ? this.b.readDoubleLE(q) : t === 'UInt16' ? this.b.readUInt16LE(q) : t === 'Reg32' || t === 'UInt32' ? this.b.readUInt32LE(q) : this.b[q]); q += SZ[t]; }
      yield { pc: p - f.off, op, a, code };
      p = q;
    }
  }
  /** Values of a literal buffer (arrays and objects). */
  literals(base: 'arr' | 'key' | 'val', off: number, n: number): string[] {
    let p = (base === 'arr' ? this.#arr : base === 'key' ? this.#okey : this.#oval || this.#arr) + off;
    const out: string[] = [], b = this.b;
    while (out.length < n && p < b.length) {
      const t = b[p], k = t & 0x70;
      let len = t & 0x0f;
      if (t & 0x80) { len = (len << 8) | b[p + 1]; p += 2; } else p++;
      for (let i = 0; i < len && out.length < n; i++) {
        const V = this.version >= 97;
        switch (k) {
          case 0x00: out.push('null'); break; case 0x10: out.push(V ? 'undefined' : 'true'); break; case 0x20: if (V) { out.push('true'); } else out.push('false'); break;
          case 0x30: out.push(String(b.readDoubleLE(p))); p += 8; break;
          case 0x40: out.push(JSON.stringify(this.strings[b.readUInt32LE(p)] ?? '')); p += 4; break;
          case 0x50: out.push(JSON.stringify(this.strings[b.readUInt16LE(p)] ?? '')); p += 2; break;
          case 0x60: out.push(JSON.stringify(this.strings[b[p]] ?? '')); p += 1; break;
          case 0x70: out.push(String(b.readInt32LE(p))); p += 4; break;
        }
      }
    }
    return out;
  }
  fname(id: number): string { const f = this.funcs[id]; return f ? `${f.name || 'anonymous'}#${id}` : `function#${id}`; }
  operand(i: HIns, k: number): string { const t = i.op.types[k], v = i.a[k]; if (i.op.str.includes(k)) return JSON.stringify(this.strings[v] ?? `?${v}`); if (i.op.fn.includes(k)) return this.fname(v); if (i.op.big.includes(k)) return this.#big[v] ?? `bigint#${v}`; if (t.startsWith('Reg')) return `r${v}`; if (t.startsWith('Addr')) return `L${i.pc + v}`; return String(v); }
  disasm(f: HFunc): string { const L = new Set<number>(); const l: HIns[] = []; let err = ''; try { for (const i of this.ins(f)) { l.push(i); i.op.types.forEach((t, k) => { if (t.startsWith('Addr') && i.op.name !== 'SwitchImm') L.add(i.pc + i.a[k]); }); for (const x of this.switchOf(f, i)?.targets ?? []) L.add(x); } } catch (e: any) { err = `\n  ; ${e.message}`; } const hs = this.handlers(f); for (const h of hs) { L.add(h.target); } return `function ${this.fname(f.id)} (parameters ${f.params}, registers ${f.frame}${f.strict ? ', strict' : ''})\n${l.map((i) => `${L.has(i.pc) ? `L${i.pc}:\n` : ''}  ${String(i.pc).padStart(5)} ${i.op.name.padEnd(24)} ${i.a.map((_, k) => this.operand(i, k)).join(', ')}`).join('\n')}${err}${hs.length ? '\n  handlers: ' + hs.map((h) => `${h.start}..${h.end} → L${h.target}`).join(', ') : ''}`; }
  switchOf(f: HFunc, i: HIns): { min: number; targets: number[]; def: number } | null { if (i.op.name !== 'SwitchImm') return null; const at = (f.off + i.pc + i.a[1] + 3) & ~3, def = i.pc + i.a[2], min = i.a[3], max = i.a[4], targets: number[] = []; for (let k = 0; k <= max - min && k < 100000; k++) targets.push(i.pc + this.b.readInt32LE(at + k * 4)); return { min, targets, def }; }

  decompile(f: HFunc): string {
    const list = [...this.ins(f)], at = new Map(list.map((x, i) => [x.pc, i])), end = f.size, lead = new Set<number>([0]), hs = this.handlers(f);
    list.forEach((i, k) => { const nx = list[k + 1]?.pc; const jt = i.op.types.findIndex((t) => t.startsWith('Addr')); const sw = this.switchOf(f, i); if (sw) { sw.targets.forEach((t) => lead.add(t)); lead.add(sw.def); if (nx !== undefined) lead.add(nx); } else if (jt >= 0) { lead.add(i.pc + i.a[jt]); if (nx !== undefined) lead.add(nx); } else if (/^(Ret|Throw|Unreachable)$/.test(i.op.name) && nx !== undefined) lead.add(nx); });
    for (const h of hs) { lead.add(h.start); if (h.end < end) lead.add(h.end); lead.add(h.target); }
    const starts = [...lead].filter((x) => at.has(x)).sort((a, b) => a - b), blocks = new Map<number, RBlock>();
    starts.forEach((s, n) => {
      const from = at.get(s)!, to = n + 1 < starts.length ? at.get(starts[n + 1])! : list.length, rb: RBlock = { id: s, ins: [], term: n + 1 < starts.length ? { k: 'goto', to: starts[n + 1] } : { k: 'end' }, exc: hs.filter((h) => s >= h.start && s < h.end).map((h) => h.target) };
      for (let k = from; k < to; k++) {
        const i = list[k], nx = list[k + 1]?.pc ?? -1, nm = i.op.name, jt = i.op.types.findIndex((t) => t.startsWith('Addr')), sw = this.switchOf(f, i);
        if (sw) { const g = new Map<number, string[]>(); sw.targets.forEach((t, q) => { if (t !== sw.def) g.set(t, [...(g.get(t) ?? []), String(sw.min + q)]); }); rb.term = { k: 'switch', on: { def: [], uses: [i.a[0]], text: (a) => a[0] }, cases: [...g].map(([t, labels]) => ({ labels, to: t })), def: sw.def }; continue; }
        // Suspension of a generator: “x = yield value”, then resumption at the indicated block
        if (/^SaveGenerator/.test(nm) && list[k + 1]?.op.name === 'Ret') { const back = i.pc + i.a[jt], rg = at.get(back), res = rg !== undefined && list[rg].op.name === 'ResumeGenerator' ? list[rg].a[0] : -1; rb.ins.push({ def: res >= 0 ? [res] : [], uses: [list[k + 1].a[0]], need: [3], p: 3, effect: true, stmt: res < 0, text: (a) => (a[0] === 'undefined' ? 'yield' : `yield ${a[0]}`) + (res < 0 ? ';' : '') }); rb.term = { k: 'goto', to: back }; continue; }
        if (nm === 'ResumeGenerator') continue;
        if (/^JmpTrue(Long)?$/.test(nm) && list[k - 1]?.op.name === 'ResumeGenerator' && list[k - 1].a[1] === i.a[1]) { rb.term = { k: 'goto', to: nx }; continue; }
        if (jt >= 0 && nm !== 'SaveGenerator' && nm !== 'SaveGeneratorLong') {
          const to2 = i.pc + i.a[jt], base = nm.replace(/Long$/, '');
          if (base === 'Jmp') { rb.term = { k: 'goto', to: to2 }; continue; }
          const uses = i.op.types.map((t, q) => (t.startsWith('Reg') ? i.a[q] : -1)).filter((x) => x >= 0);
          const C: Record<string, string> = { JLess: '<', JLessN: '<', JLessEqual: '<=', JLessEqualN: '<=', JGreater: '>', JGreaterN: '>', JGreaterEqual: '>=', JGreaterEqualN: '>=', JEqual: '==', JNotEqual: '!=', JStrictEqual: '===', JStrictNotEqual: '!==' };
          const neg = base.startsWith('JNot') && !C[base], key = neg ? 'J' + base.slice(4) : base, sy = C[key];
          const ct = (a: string[]): string => base === 'JmpTrue' ? a[0] : base === 'JmpFalse' ? `!${/^[\w$.]+(\([^()]*\))?$/.test(a[0]) ? a[0] : `(${a[0]})`}` : base === 'JmpUndefined' ? `${a[0]} === undefined` : sy ? (neg ? `!(${a[0]} ${sy} ${a[1]})` : `${a[0]} ${sy} ${a[1]}`) : `${base}(${a.join(', ')})`;
          rb.term = { k: 'if', cond: { def: [], uses, need: uses.map(() => 11), text: ct }, then: to2, else: nx };
          continue;
        }
        if (nm === 'Ret') { rb.term = { k: 'end', ins: { def: [], uses: [i.a[0]], text: (a) => (a[0] === 'undefined' ? 'return;' : `return ${a[0]};`) } }; continue; }
        if (nm === 'Throw') { rb.term = { k: 'end', ins: { def: [], uses: [i.a[0]], text: (a) => `throw ${a[0]};` } }; continue; }
        if (nm === 'Unreachable') { rb.term = { k: 'end' }; continue; }
        const r = this.#rins(f, i);
        if (r) rb.ins.push(r);
      }
      blocks.set(s, rb);
    });
    const tries: TryRegion[] = [];
    for (const h of hs.slice().sort((a, b) => (b.end - b.start) - (a.end - a.start))) tries.push({ start: h.start, blocks: new Set(starts.filter((x) => x >= h.start && x < h.end)), handlers: [{ head: 'catch (e)', block: h.target }] });
    const body = structureRegisters(blocks, 0, tries, { name: (r) => `r${r}`, labels: true });
    if (body[body.length - 1] === 'return;') body.pop();
    const used = new Set<string>();
    for (const l of body) for (const m of l.matchAll(/(?<![\w.$"])r\d+\b/g)) used.add(m[0]);
    const ps = Array.from({ length: Math.max(0, f.params - 1) }, (_, k) => `a${k + 1}`);
    return `${f.kind === 2 || list[0]?.op.name === 'StartGenerator' ? 'function* ' : 'function '}${(f.name || `anonymous_${f.id}`).replace(/[^\w$]/g, '_')}(${ps.join(', ')}) { // #${f.id}${f.strict ? ', strict' : ''}\n${used.size ? `    let ${[...used].sort((a, b) => Number(a.slice(1)) - Number(b.slice(1))).join(', ')};\n` : ''}${body.map((l) => '    ' + l).join('\n')}\n}`;
  }
  #rins(f: HFunc, i: HIns): RIns | null {
    const n = i.op.name.replace(/(LongIndex|Long|L|Short)$/, (m, _p, off) => (off > 0 && !/^(Null|MovLong)$/.test(i.op.name) ? '' : m)), a = i.a, S = (k: number) => this.strings[a[k]] ?? '', R = (x: Partial<RIns> & { text: RIns['text'] }): RIns => ({ def: [a[0]], uses: [], ...x });
    const id = (s: string) => /^[A-Za-z_$][\w$]*$/.test(s), prop = (o: string, s: string) => (id(s) ? `${o}.${s}` : `${o}[${JSON.stringify(s)}]`);
    const cst = (e: string) => R({ text: () => e, remat: true });
    const un = (sy: string) => R({ uses: [a[1]], need: [15], p: 15, text: (x) => `${sy}${x[0]}` });
    const bin = (sy: string, p: number) => R({ uses: [a[1], a[2]], need: [p, p + 1], p, text: (x) => `${x[0]} ${sy} ${x[1]}`, read: false });
    const B: Record<string, [string, number]> = { Add: ['+', 12], AddN: ['+', 12], AddS: ['+', 12], Sub: ['-', 12], SubN: ['-', 12], Mul: ['*', 13], MulN: ['*', 13], Div: ['/', 13], DivN: ['/', 13], Mod: ['%', 13], LShift: ['<<', 11], RShift: ['>>', 11], URshift: ['>>>', 11], BitAnd: ['&', 8], BitXor: ['^', 7], BitOr: ['|', 6], Eq: ['==', 9], Neq: ['!=', 9], StrictEq: ['===', 9], StrictNeq: ['!==', 9], Less: ['<', 10], LessEq: ['<=', 10], Greater: ['>', 10], GreaterEq: ['>=', 10], InstanceOf: ['instanceof', 10], IsIn: ['in', 10] };
    if (B[i.op.name]) return bin(...B[i.op.name]);
    const call = (callee: number, args: number[], nw = false): RIns => R({ uses: [callee, ...args], effect: true, need: [18], text: (x) => { const [c, th, ...rest] = x, as = rest.join(', '); if (nw) return `new ${c}(${as})`; const obj = memberObject(c); if (obj !== undefined && obj === th) return `${c}(${as})`; if (th === 'undefined' || th === undefined) return `${c}(${as})`; return `${c}.call(${[th, ...rest].join(', ')})`; } });
    const spill = (k: number) => Array.from({ length: k }, (_, q) => f.frame - (this.version >= 97 ? 8 : 7) - q);
    switch (n) {
      case 'Mov': case 'MovLong': return R({ uses: [a[1]], text: (x) => x[0] });
      case 'LoadParam': return cst(a[1] === 0 ? 'this' : `a${a[1]}`);
      case 'LoadConstUInt8': case 'LoadConstInt': case 'LoadConstDouble': return cst(Object.is(a[1], -0) ? '-0' : String(a[1]));
      case 'LoadConstString': return cst(JSON.stringify(S(1)));
      case 'LoadConstBigInt': return cst(this.operand(i, 1));
      case 'LoadConstUndefined': return cst('undefined'); case 'LoadConstNull': return cst('null'); case 'LoadConstTrue': return cst('true'); case 'LoadConstFalse': return cst('false'); case 'LoadConstZero': return cst('0'); case 'LoadConstEmpty': return cst('/* empty */ undefined');
      case 'LoadThisNS': case 'CoerceThisNS': return cst('this');
      case 'GetGlobalObject': return cst('globalThis'); case 'GetNewTarget': return cst('new.target');
      case 'Negate': return un('-'); case 'Not': return un('!'); case 'BitNot': return un('~'); case 'TypeOf': return un('typeof '); case 'ToNumber': case 'ToNumeric': return un('+'); case 'ToInt32': return R({ uses: [a[1]], need: [6], p: 6, text: (x) => `${x[0]} | 0` }); case 'AddEmptyString': return R({ uses: [a[1]], need: [12], p: 12, text: (x) => `"" + ${x[0]}` });
      case 'Inc': return R({ uses: [a[1]], need: [12], p: 12, text: (x) => `${x[0]} + 1` }); case 'Dec': return R({ uses: [a[1]], need: [12], p: 12, text: (x) => `${x[0]} - 1` });
      case 'GetById': case 'TryGetById': return R({ uses: [a[1]], need: [18], p: 18, read: true, text: (x) => (x[0] === 'globalThis' && id(S(3)) ? S(3) : prop(x[0], S(3))) });
      case 'PutById': case 'TryPutById': case 'PutByIdLoose': case 'PutByIdStrict': case 'TryPutByIdLoose': case 'TryPutByIdStrict': { const s = S(i.op.str[0] ?? 3); return R({ def: [], uses: [a[0], a[1]], need: [18], stmt: true, effect: true, text: (x) => `${x[0] === 'globalThis' && id(s) ? s : prop(x[0], s)} = ${x[1]};` }); }
      case 'PutNewOwnById': case 'PutNewOwnNEById': case 'DefineOwnById': case 'PutOwnBySlotIdx': { const s = S(i.op.str[0] ?? 2); return R({ def: [], uses: [a[0], a[1]], need: [18], stmt: true, effect: true, text: (x) => `${prop(x[0], s)} = ${x[1]};` }); }
      case 'PutOwnByIndex': case 'DefineOwnByIndex': return R({ def: [], uses: [a[0], a[1]], need: [18], stmt: true, effect: true, text: (x) => `${x[0]}[${a[2]}] = ${x[1]};` });
      case 'PutOwnByVal': case 'DefineOwnByVal': return R({ def: [], uses: [a[0], a[2], a[1]], need: [18], stmt: true, effect: true, text: (x) => `${x[0]}[${x[1]}] = ${x[2]};` });
      case 'PutByVal': case 'PutByValLoose': case 'PutByValStrict': return R({ def: [], uses: [a[0], a[1], a[2]], need: [18], stmt: true, effect: true, text: (x) => `${x[0]}[${x[1]}] = ${x[2]};` });
      case 'GetByVal': return R({ uses: [a[1], a[2]], need: [18], p: 18, read: true, text: (x) => `${x[0]}[${x[1]}]` });
      case 'GetByIndex': return R({ uses: [a[1]], need: [18], p: 18, read: true, text: (x) => `${x[0]}[${a[2]}]` });
      case 'DelById': case 'DelByIdLoose': case 'DelByIdStrict': return R({ uses: [a[1]], need: [18], p: 15, effect: true, text: (x) => `delete ${prop(x[0], S(i.op.str[0] ?? 2))}` });
      case 'DelByVal': case 'DelByValLoose': case 'DelByValStrict': return R({ uses: [a[1], a[2]], need: [18], p: 15, effect: true, text: (x) => `delete ${x[0]}[${x[1]}]` });
      case 'NewObject': return R({ text: () => '{}' }); case 'NewObjectWithParent': return R({ uses: [a[1]], text: (x) => `Object.create(${x[0]})`, effect: true });
      case 'NewArray': return R({ text: () => (a[1] ? `new Array(${a[1]})` : '[]') });
      case 'NewArrayWithBuffer': return R({ text: () => { const v = this.literals('arr', a[3], a[2]); return `[${v.slice(0, 200).join(', ')}${v.length > 200 ? ', …' : ''}]`; } });
      case 'NewObjectWithBuffer': return R({ text: () => { if (this.version >= 97) return '{ /* literal */ }'; const ks = this.literals('key', a[3], a[2]), vs = this.literals('val', a[4], a[2]); return `{ ${ks.map((k, q) => `${/^"[A-Za-z_$][\w$]*"$/.test(k) ? k.slice(1, -1) : k}: ${vs[q] ?? '?'}`).join(', ')} }`; } });
      case 'CreateRegExp': return R({ text: () => regexLiteral(S(1), S(2)) });
      case 'CreateClosure': case 'CreateGeneratorClosure': case 'CreateAsyncClosure': case 'CreateGenerator': return R({ uses: [a[1]], text: () => `fn_${this.fname(a[2]).replace(/[^\w$]+/g, '_')}` });
      case 'CreateEnvironment': case 'CreateFunctionEnvironment': return R({ text: () => `env${0}`, def: [a[0]] }); case 'CreateInnerEnvironment': return R({ uses: [a[1]], text: (x) => `newEnv(${x[0]})` });
      case 'GetEnvironment': case 'GetParentEnvironment': return cst(`env_parent${a[a.length - 1]}`);
      case 'LoadFromEnvironment': return R({ uses: [a[1]], need: [18], p: 18, read: true, text: (x) => `${x[0]}.v${a[2]}` });
      case 'StoreToEnvironment': case 'StoreNPToEnvironment': return R({ def: [], uses: [a[0], a[2]], need: [18], stmt: true, effect: true, text: (x) => `${x[0]}.v${a[1]} = ${x[1]};` });
      case 'DeclareGlobalVar': return R({ def: [], stmt: true, effect: true, text: () => `var ${S(0)};` });
      case 'Call1': return call(a[1], [a[2]]); case 'Call2': return call(a[1], [a[2], a[3]]); case 'Call3': return call(a[1], [a[2], a[3], a[4]]); case 'Call4': return call(a[1], [a[2], a[3], a[4], a[5]]);
      case 'Call': return call(a[1], spill(a[2])); case 'Construct': return call(a[1], spill(a[2]), true);
      case 'CallDirect': return R({ uses: spill(a[1]), effect: true, text: (x) => `fn_${this.fname(a[2]).replace(/[^\w$]+/g, '_')}(${x.slice(1).join(', ')})` });
      case 'CallBuiltin': return R({ uses: spill(a[2]).slice(1), effect: true, text: (x) => `builtin_${a[1]}(${x.join(', ')})` });
      case 'GetBuiltinClosure': return cst(`builtin_${a[1]}`);
      case 'Catch': return R({ text: () => 'e', effect: true });
      case 'CreateThis': case 'CreateThisForNew': case 'CreateThisForSuper': return R({ uses: [a[1]], text: (x) => `Object.create(${x[0]})`, effect: true });
      case 'SelectObject': return R({ uses: [a[1], a[2]], text: (x) => (/^new /.test(x[1]) ? x[1] : `(${x[1]} ?? ${x[0]})`) });
      case 'ReifyArguments': case 'ReifyArgumentsLoose': case 'ReifyArgumentsStrict': return cst('arguments'); case 'GetArgumentsLength': return cst('arguments.length'); case 'GetArgumentsPropByVal': case 'GetArgumentsPropByValLoose': case 'GetArgumentsPropByValStrict': return R({ uses: [a[1]], read: true, p: 18, text: (x) => `arguments[${x[0]}]` });
      case 'IteratorBegin': return R({ uses: [a[1]], need: [18], effect: true, def: [a[0]], text: (x) => `iterator(${x[0]})` });
      case 'IteratorNext': return R({ uses: [a[1]], effect: true, text: (x) => `next(${x[0]})` }); case 'IteratorClose': return R({ def: [], uses: [a[0]], stmt: true, effect: true, text: (x) => `close(${x[0]});` });
      case 'GetPNameList': return R({ uses: [a[1]], def: [a[0]], effect: true, text: (x) => `keys(${x[0]})` }); case 'GetNextPName': return R({ uses: [a[1]], effect: true, text: (x) => `nextKey(${x[0]})` });
      case 'ThrowIfEmpty': return R({ uses: [a[1]], text: (x) => x[0], effect: true }); case 'DirectEval': return R({ uses: [a[1]], effect: true, text: (x) => `eval(${x[0]})` });
      case 'StartGenerator': case 'CompleteGenerator': case 'AsyncBreakCheck': case 'ProfilePoint': case 'ThrowIfHasRestrictedGlobalProperty': return null;
      case 'ResumeGenerator': return R({ text: () => 'resume()', effect: true, def: [a[0]] });
      case 'SaveGenerator': return R({ def: [], stmt: true, effect: true, text: () => `/* yield: resumption at L${i.pc + a[0]} */` });
      case 'Debugger': return R({ def: [], stmt: true, effect: true, text: () => 'debugger;' });
    }
    const regs = i.op.types.map((t, k) => (t.startsWith('Reg') ? k : -1)).filter((k) => k >= 0);
    return R({ def: regs.length && regs[0] === 0 ? [a[0]] : [], uses: regs.slice(regs[0] === 0 ? 1 : 0).map((k) => a[k]), effect: true, text: (x) => { let k = 0; return `${i.op.name}(${i.op.types.map((t, q) => (q === 0 && t.startsWith('Reg') ? '' : t.startsWith('Reg') ? x[k++] : this.operand(i, q))).filter(Boolean).join(', ')})`; } });
  }
  calls(f: HFunc): number[] { const s = new Set<number>(); try { for (const i of this.ins(f)) for (const k of i.op.fn) s.add(i.a[k]); } catch { /* partial */ } return [...s]; }
  /** Functions using a string. */
  usesOf(pred: (s: string) => boolean): { f: HFunc; s: string }[] { const want = new Set<number>(); this.strings.forEach((s, i) => { if (pred(s)) want.add(i); }); const out: { f: HFunc; s: string }[] = []; for (const f of this.funcs) { const seen = new Set<number>(); try { for (const i of this.ins(f)) for (const k of i.op.str) if (want.has(i.a[k]) && !seen.has(i.a[k])) { seen.add(i.a[k]); out.push({ f, s: this.strings[i.a[k]] }); } } catch { /* partial */ } } return out; }
}
export const isHermes = (b: Uint8Array) => b.length > 8 && Buffer.from(b.buffer, b.byteOffset, 8).readBigUInt64LE(0) === 0x1f1903c103bc1fc6n;
