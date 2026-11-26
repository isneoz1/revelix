// Bytecode Lua 5.1 à 5.4 et LuaJIT : lecture, désassemblage, pseudo-Lua.
import { Cursor } from '../util/bin.ts';
import { structureRegisters, type RBlock, type RIns } from './regvm.ts';

const O51 = 'MOVE LOADK LOADBOOL LOADNIL GETUPVAL GETGLOBAL GETTABLE SETGLOBAL SETUPVAL SETTABLE NEWTABLE SELF ADD SUB MUL DIV MOD POW UNM NOT LEN CONCAT JMP EQ LT LE TEST TESTSET CALL TAILCALL RETURN FORLOOP FORPREP TFORLOOP SETLIST CLOSE CLOSURE VARARG'.split(' ');
const O52 = 'MOVE LOADK LOADKX LOADBOOL LOADNIL GETUPVAL GETTABUP GETTABLE SETTABUP SETUPVAL SETTABLE NEWTABLE SELF ADD SUB MUL DIV MOD POW UNM NOT LEN CONCAT JMP EQ LT LE TEST TESTSET CALL TAILCALL RETURN FORLOOP FORPREP TFORCALL TFORLOOP SETLIST CLOSURE VARARG EXTRAARG'.split(' ');
const O53 = 'MOVE LOADK LOADKX LOADBOOL LOADNIL GETUPVAL GETTABUP GETTABLE SETTABUP SETUPVAL SETTABLE NEWTABLE SELF ADD SUB MUL MOD POW DIV IDIV BAND BOR BXOR SHL SHR UNM BNOT NOT LEN CONCAT JMP EQ LT LE TEST TESTSET CALL TAILCALL RETURN FORLOOP FORPREP TFORCALL TFORLOOP SETLIST CLOSURE VARARG EXTRAARG'.split(' ');
const O54 = 'MOVE LOADI LOADF LOADK LOADKX LOADFALSE LFALSESKIP LOADTRUE LOADNIL GETUPVAL SETUPVAL GETTABUP GETTABLE GETI GETFIELD SETTABUP SETTABLE SETI SETFIELD NEWTABLE SELF ADDI ADDK SUBK MULK MODK POWK DIVK IDIVK BANDK BORK BXORK SHRI SHLI ADD SUB MUL MOD POW DIV IDIV BAND BOR BXOR SHL SHR MMBIN MMBINI MMBINK UNM BNOT NOT LEN CONCAT CLOSE TBC JMP EQ LT LE EQK EQI LTI LEI GTI GEI TEST TESTSET CALL TAILCALL RETURN RETURN0 RETURN1 FORLOOP FORPREP TFORPREP TFORCALL TFORLOOP SETLIST CLOSURE VARARG VARARGPREP EXTRAARG'.split(' ');
const LJ21 = 'ISLT ISGE ISLE ISGT ISEQV ISNEV ISEQS ISNES ISEQN ISNEN ISEQP ISNEP ISTC ISFC IST ISF ISTYPE ISNUM MOV NOT UNM LEN ADDVN SUBVN MULVN DIVVN MODVN ADDNV SUBNV MULNV DIVNV MODNV ADDVV SUBVV MULVV DIVVV MODVV POW CAT KSTR KCDATA KSHORT KNUM KPRI KNIL UGET USETV USETS USETN USETP UCLO FNEW TNEW TDUP GGET GSET TGETV TGETS TGETB TGETR TSETV TSETS TSETB TSETM TSETR CALLM CALL CALLMT CALLT ITERC ITERN VARG ISNEXT RETM RET RET0 RET1 FORI JFORI FORL IFORL JFORL ITERL IITERL JITERL LOOP ILOOP JLOOP JMP FUNCF IFUNCF JFUNCF FUNCV IFUNCV JFUNCV FUNCC FUNCCW'.split(' ');
const LJ20 = LJ21.filter((x) => !['ISTYPE', 'ISNUM', 'TGETR', 'TSETR'].includes(x));
// Format des opérandes LuaJIT : mode de D (ou B,C)
const LJD: Record<string, string> = { ISEQS: 'str', ISNES: 'str', ISEQN: 'num', ISNEN: 'num', ISEQP: 'pri', ISNEP: 'pri', KSTR: 'str', KCDATA: 'cdata', KSHORT: 'lits', KNUM: 'num', KPRI: 'pri', USETS: 'str', USETN: 'num', USETP: 'pri', FNEW: 'func', TDUP: 'tab', GGET: 'str', GSET: 'str', JMP: 'jump', FORI: 'jump', JFORI: 'jump', FORL: 'jump', IFORL: 'jump', JFORL: 'lit', ITERL: 'jump', IITERL: 'jump', JITERL: 'lit', LOOP: 'jump', ILOOP: 'jump', JLOOP: 'lit', UCLO: 'jump', ISNEXT: 'jump' };

export interface LuaFn { id: string; source: string; line: number; lastLine: number; params: number; vararg: boolean; stack: number; code: number[]; k: any[]; protos: LuaFn[]; upvals: { instack: number; idx: number; name: string }[]; lines: number[]; locals: { name: string; start: number; end: number }[]; jitK?: { num: any[]; gc: any[] } }
export interface LuaFile { ver: string; fn: LuaFn; stripped: boolean; all: LuaFn[]; le: boolean }
class LuaStr { s: Buffer; constructor(b: Buffer) { this.s = b; } }
const str = (b: Buffer): string => { const t = b.toString('utf8'); return t.includes('\ufffd') ? b.toString('latin1') : t; };
export const luaQuote = (s: string): string => '"' + s.replace(/[\\"]/g, '\\$&').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t').replace(/[\x00-\x1f\x7f]/g, (c) => '\\' + c.charCodeAt(0).toString().padStart(3, '0')) + '"';

export function parseLua(b: Buffer): LuaFile {
  if (b[0] !== 0x1b) throw new Error('Signature Lua absente');
  if (b.toString('latin1', 1, 3) === 'LJ') return parseJit(b);
  if (b.toString('latin1', 1, 4) !== 'Lua') throw new Error('Signature Lua absente');
  const v = b[4], c = new Cursor(b, true);
  if (v < 0x51 || v > 0x54) throw new Error(`Lua ${v >> 4}.${v & 15} non pris en charge`);
  c.pos = 6;
  let si = 4, sz = 8, sn = 8, sint = 8, floatNum = true, le = true;
  if (v <= 0x52) { le = c.ru8() === 1; si = c.ru8(); sz = c.ru8(); c.ru8(); sn = c.ru8(); floatNum = c.ru8() === 0; if (v === 0x52) c.pos += 6; c.le = le; }
  else { c.pos += 6; if (v === 0x53) { si = c.ru8(); sz = c.ru8(); c.ru8(); sint = c.ru8(); sn = c.ru8(); } else { c.ru8(); sint = c.ru8(); sn = c.ru8(); } const t = c.rbytes(sint); le = t[0] === 0x78; c.le = le; c.pos += sn; c.pos++; }
  const varint = (): number => { let x = 0; for (let i = 0; i < 10; i++) { const q = c.ru8(); x = x * 128 + (q & 0x7f); if (q & 0x80) break; } return x; };
  const int = (): number => (v === 0x54 ? varint() : si === 8 ? c.rn64() : c.ri32());
  const size = (): number => (v === 0x54 ? varint() : sz === 8 ? c.rn64() : c.ru32());
  const num = (): number => { const r = sn === 8 ? (floatNum ? c.f64(c.pos) : Number(c.i64(c.pos))) : floatNum ? c.f32(c.pos) : c.i32(c.pos); c.pos += sn; return r; };
  const integer = (): number | bigint => { const r = sint === 8 ? c.i64(c.pos) : BigInt(c.i32(c.pos)); c.pos += sint; return r >= -9007199254740991n && r <= 9007199254740991n ? Number(r) : r; };
  const string = (): Buffer | null => { let n: number; if (v >= 0x53) { n = v === 0x54 ? varint() : c.ru8(); if (v === 0x53 && n === 0xff) n = size(); if (n === 0) return null; return c.rbytes(n - 1); } n = size(); if (n === 0) return null; const s = c.rbytes(n); return s.subarray(0, n - 1); };
  const all: LuaFn[] = [];
  let stripped = true;
  const list = <T>(f: () => T): T[] => { const n = int(); if (n < 0 || n > 10_000_000) throw new Error('compteur invalide'); return Array.from({ length: n }, f); };
  const fn = (id: string, parentSrc: string): LuaFn => {
    const f: LuaFn = { id, source: '', line: 0, lastLine: 0, params: 0, vararg: false, stack: 0, code: [], k: [], protos: [], upvals: [], lines: [], locals: [] };
    all.push(f);
    if (v !== 0x52) { const s = string(); f.source = s ? str(s) : parentSrc; }
    f.line = int(); f.lastLine = int();
    let nups = 0;
    if (v === 0x51) nups = c.ru8();
    f.params = c.ru8(); f.vararg = c.ru8() !== 0; f.stack = c.ru8();
    f.code = list(() => c.ru32());
    const konst = (): any => { const t = c.ru8(); if (v === 0x54) { if (t === 0) return null; if (t === 1) return false; if (t === 0x11) return true; if (t === 3) return integer(); if (t === 0x13) return { f: num() }; const s = string(); return new LuaStr(s ?? Buffer.alloc(0)); } if (t === 0) return null; if (t === 1) return c.ru8() !== 0; if (t === 3) return v === 0x53 ? { f: num() } : num(); if (t === 0x13) return integer(); return new LuaStr(string() ?? Buffer.alloc(0)); };
    f.k = list(konst);
    let n = 0;
    const protos = () => { f.protos = list(() => fn(`${id}.${n++}`, f.source)); };
    const ups = () => { f.upvals = list(() => { const u = { instack: c.ru8(), idx: c.ru8(), name: '' }; if (v === 0x54) c.ru8(); return u; }); };
    if (v === 0x51) protos();
    else if (v === 0x52) { protos(); ups(); const s = string(); f.source = s ? str(s) : parentSrc; }
    else { ups(); protos(); }
    if (v === 0x54) { const ln = int(), raw = c.rbytes(ln); const abs = list(() => ({ pc: int(), line: int() })); let cur = f.line; for (let i = 0; i < ln; i++) { const d = raw.readInt8(i); if (d === -128) { const a = abs.find((x) => x.pc === i); if (a) cur = a.line; } else cur += d; f.lines.push(cur); } }
    else f.lines = list(() => int());
    f.locals = list(() => { const s = string(); return { name: s ? str(s) : '', start: int(), end: int() }; });
    const un = list(() => { const s = string(); return s ? str(s) : ''; });
    if (v === 0x51) f.upvals = Array.from({ length: nups }, (_, i) => ({ instack: 0, idx: i, name: un[i] ?? '' })); else un.forEach((x, i) => { if (f.upvals[i]) f.upvals[i].name = x; });
    if (f.lines.length || f.locals.length) stripped = false;
    return f;
  };
  const f = fn('main', '');
  return { ver: `${v >> 4}.${v & 15}`, fn: f, stripped, all, le };
}
function parseJit(b: Buffer): LuaFile {
  const c = new Cursor(b, true), ver = b[3];
  c.pos = 4;
  const u = (): number => { let r = 0, s = 1; for (let i = 0; i < 6; i++) { const q = c.ru8(); r += (q & 0x7f) * s; if (q < 0x80) break; s *= 128; } return r; };
  const flags = u(), strip = !!(flags & 2), fr2 = !!(flags & 8);
  c.le = !(flags & 1);
  const src = strip ? '' : (() => { const n = u(); return c.rbytes(n).toString('utf8'); })();
  const all: LuaFn[] = [], stack: LuaFn[] = [];
  void fr2;
  while (c.pos < b.length) {
    const len = u();
    if (!len) break;
    const end = c.pos + len, f: LuaFn = { id: `f${all.length}`, source: src, line: 0, lastLine: 0, params: 0, vararg: false, stack: 0, code: [], k: [], protos: [], upvals: [], lines: [], locals: [] };
    const fl = c.ru8();
    f.params = c.ru8(); f.stack = c.ru8(); f.vararg = !!(fl & 2);
    const nuv = c.ru8(), ngc = u(), nnum = u(), nbc = u();
    let dbg = 0;
    if (!strip) { dbg = u(); if (dbg) { f.line = u(); const nl = u(); f.lastLine = f.line + nl; } }
    for (let i = 0; i < nbc; i++) f.code.push(c.ru32());
    for (let i = 0; i < nuv; i++) { const x = c.ru16(); f.upvals.push({ instack: x >> 15, idx: x & 0x3fff, name: '' }); }
    const num2 = (lo: number, hi: number) => { const t = Buffer.alloc(8); t.writeUInt32LE(lo >>> 0, 0); t.writeUInt32LE(hi >>> 0, 4); return t.readDoubleLE(0); };
    const tab = (): any => { const na = u(), nh = u(); const item = (): any => { const t = u(); if (t === 0) return null; if (t === 1) return false; if (t === 2) return true; if (t === 3) { const x = u(); return x | 0; } if (t === 4) { const lo = u(), hi = u(); return num2(lo, hi); } return new LuaStr(c.rbytes(t - 5)); }; const arr = Array.from({ length: na }, item), hash: [any, any][] = []; for (let i = 0; i < nh; i++) { const k = item(); hash.push([k, item()]); } return { arr, hash }; };
    const gc: any[] = [];
    for (let i = 0; i < ngc; i++) { const t = u(); if (t === 0) { const ch = stack.pop(); if (ch) f.protos.push(ch); gc.push({ child: ch }); } else if (t === 1) gc.push(tab()); else if (t <= 4) { const lo = u(), hi = u(); if (t === 4) { u(); u(); } gc.push((BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0)); } else gc.push(new LuaStr(c.rbytes(t - 5))); }
    const nums: any[] = [];
    for (let i = 0; i < nnum; i++) { const p = c.pos, isnum = b[p] & 1; let r = b[p] >> 1 & 0x3f, s = 64; if (b[c.pos++] & 0x80) { for (let k = 0; k < 5; k++) { const q = b[c.pos++]; r += (q & 0x7f) * s; s *= 128; if (q < 0x80) break; } } nums.push(isnum ? num2(r, u()) : r | 0); }
    f.jitK = { num: nums, gc };
    if (dbg) { const w = f.lastLine - f.line < 256 ? 1 : f.lastLine - f.line < 65536 ? 2 : 4; for (let i = 0; i < nbc; i++) f.lines.push(f.line + (w === 1 ? c.ru8() : w === 2 ? c.ru16() : c.ru32())); for (let i = 0; i < nuv; i++) f.upvals[i].name = c.rcstr(); }
    c.pos = end;
    all.push(f); stack.push(f);
  }
  const main = stack[stack.length - 1] ?? all[all.length - 1];
  const name = (f: LuaFn, id: string) => { f.id = id; f.protos.forEach((p, i) => name(p, `${id}.${i}`)); };
  if (main) name(main, 'main');
  return { ver: `JIT ${ver === 1 ? '2.0' : '2.1'}`, fn: main, stripped: strip, all, le: !(flags & 1) };
}
interface LI { pc: number; op: string; a: number; b: number; c: number; bx: number; sbx: number; k: number; raw: number; ax: number; sj: number }
export function luaIns(file: LuaFile, f: LuaFn): LI[] {
  if (file.ver.startsWith('JIT')) { const t = file.ver.endsWith('2.0') ? LJ20 : LJ21; return f.code.map((w, pc) => ({ pc, op: t[w & 255] ?? `OP${w & 255}`, a: (w >> 8) & 255, c: (w >> 16) & 255, b: w >>> 24, bx: w >>> 16, sbx: (w >>> 16) - 0x8000, k: 0, raw: w, ax: 0, sj: 0 })); }
  const v54 = file.ver === '5.4', t = { '5.1': O51, '5.2': O52, '5.3': O53, '5.4': O54 }[file.ver as '5.1'];
  return f.code.map((w, pc) => v54 ? { pc, op: t[w & 0x7f] ?? `OP${w & 0x7f}`, a: (w >>> 7) & 255, k: (w >>> 15) & 1, b: (w >>> 16) & 255, c: w >>> 24, bx: w >>> 15, sbx: (w >>> 15) - 65535, raw: w, ax: w >>> 7, sj: (w >>> 7) - 16777215 } : { pc, op: t[w & 0x3f] ?? `OP${w & 0x3f}`, a: (w >>> 6) & 255, c: (w >>> 14) & 511, b: w >>> 23, bx: w >>> 14, sbx: (w >>> 14) - 131071, k: 0, raw: w, ax: w >>> 6, sj: 0 });
}
export const luaK = (v: any): string => (v === null || v === undefined ? 'nil' : v instanceof LuaStr ? luaQuote(str(v.s)) : typeof v === 'object' && 'f' in v ? (Number.isInteger(v.f) ? `${v.f}.0` : String(v.f)) : typeof v === 'object' && 'arr' in v ? `{ ${[...v.arr.map(luaK).filter((x: string, i: number) => i > 0 || x !== 'nil'), ...v.hash.map(([k, x]: any) => `${k instanceof LuaStr && /^[A-Za-z_]\w*$/.test(str(k.s)) ? str(k.s) : `[${luaK(k)}]`} = ${luaK(x)}`)].join(', ')} }` : typeof v === 'object' && 'child' in v ? 'function' : String(v));
const jumpOps = new Set(['JMP', 'FORLOOP', 'FORPREP', 'TFORPREP', 'TFORLOOP']);
export function luaTarget(file: LuaFile, i: LI): number | null {
  if (file.ver.startsWith('JIT')) return LJD[i.op] === 'jump' ? i.pc + 1 + i.sbx : null;
  if (!jumpOps.has(i.op)) return null;
  if (file.ver === '5.4') { if (i.op === 'JMP') return i.pc + 1 + i.sj; if (i.op === 'FORLOOP' || i.op === 'TFORLOOP') return i.pc + 1 - i.bx; if (i.op === 'FORPREP') return i.pc + 1 + i.bx + 1; return i.pc + 1 + i.bx; }
  if (file.ver === '5.1' && i.op === 'TFORLOOP') return null;
  return i.pc + 1 + i.sbx;
}
export function luaDis(file: LuaFile, f: LuaFn): string {
  const K = (n: number) => luaK(f.k[n]), jit = file.ver.startsWith('JIT');
  const ins = luaIns(file, f);
  const txt = (i: LI): string => {
    const t = luaTarget(file, i);
    if (jit) { const m = LJD[i.op], gc = (n: number) => f.jitK!.gc[f.jitK!.gc.length - 1 - n]; const d = m === 'str' || m === 'tab' || m === 'func' || m === 'cdata' ? luaK(gc(i.bx)) : m === 'num' ? luaK(f.jitK!.num[i.bx]) : m === 'pri' ? ['nil', 'false', 'true'][i.bx] : m === 'lits' ? String((i.bx << 16) >> 16) : m === 'jump' ? `→ ${t}` : ''; const abc = /^(ADD|SUB|MUL|DIV|MOD)(VN|NV|VV)$|^(POW|CAT|TGET|TSET[VSBR]|CALL|VARG|ITER[CN])/.test(i.op); return abc ? `${i.a} ${i.b} ${i.c}${/^T[GS]ETS$/.test(i.op) ? ` ; ${luaK(gc(i.c))}` : /VN$|NV$/.test(i.op) ? ` ; ${luaK(f.jitK!.num[i.c])}` : ''}` : `${i.a} ${m ? '' : i.bx} ${d ? `; ${d}` : ''}`; }
    const rk = (n: number) => (n & 256 ? `K(${K(n & 255)})` : `R${n}`);
    if (t !== null) return `R${i.a} → ${t}`;
    if (file.ver === '5.4') { if (/^(GETFIELD|GETTABUP|SETFIELD)$/.test(i.op)) return `${i.a} ${i.b} ${i.c} ; ${K(i.op === 'SETFIELD' ? i.b : i.c)}`; if (i.op === 'LOADK') return `${i.a} ; ${K(i.bx)}`; if (i.op === 'LOADI' || i.op === 'LOADF') return `${i.a} ${i.sbx}`; if (i.op === 'CLOSURE') return `${i.a} ; ${f.protos[i.bx]?.id}`; return `${i.a} ${i.b} ${i.c}${i.k ? ' k' : ''}${/K$/.test(i.op) ? ` ; ${K(i.c)}` : ''}`; }
    if (i.op === 'LOADK' || i.op === 'GETGLOBAL' || i.op === 'SETGLOBAL') return `R${i.a} ; ${K(i.bx)}`;
    if (i.op === 'CLOSURE') return `R${i.a} ; ${f.protos[i.bx]?.id}`;
    if (/^(GETTABLE|SETTABLE|SELF|ADD|SUB|MUL|DIV|IDIV|MOD|POW|BAND|BOR|BXOR|SHL|SHR|EQ|LT|LE|GETTABUP|SETTABUP)$/.test(i.op)) return `R${i.a} ${rk(i.b)} ${rk(i.c)}`;
    return `R${i.a} ${i.b} ${i.c}`;
  };
  return `; ${f.id} ${f.source ? `${f.source}:${f.line}-${f.lastLine}` : ''} paramètres ${f.params}${f.vararg ? ' ...' : ''}, registres ${f.stack}\n${ins.map((i) => `${String(f.lines[i.pc] ?? '').padStart(5)} ${String(i.pc).padStart(5)} ${i.op.padEnd(11)} ${txt(i)}`.trimEnd()).join('\n')}`;
}
export function luaDecompile(file: LuaFile, f: LuaFn, depth = 0): string {
  if (file.ver.startsWith('JIT')) return `-- LuaJIT : désassemblage\n${luaDis(file, f).split('\n').map((l) => '-- ' + l).join('\n')}${f.protos.map((p) => '\n' + luaDecompile(file, p)).join('')}`;
  const v = file.ver, v54 = v === '5.4', ins = luaIns(file, f), K = (n: number) => f.k[n], ks = (n: number) => luaK(f.k[n]);
  const isName = (s: string) => /^[A-Za-z_]\w*$/.test(s) && !/^(and|break|do|else|elseif|end|false|for|function|goto|if|in|local|nil|not|or|repeat|return|then|true|until|while)$/.test(s);
  const key = (o: string, k: any) => (k instanceof LuaStr && isName(str(k.s)) ? `${o}.${str(k.s)}` : `${o}[${luaK(k)}]`);
  const P: Record<string, [string, number]> = { ADD: ['+', 12], SUB: ['-', 12], MUL: ['*', 13], DIV: ['/', 13], IDIV: ['//', 13], MOD: ['%', 13], POW: ['^', 16], BAND: ['&', 8], BOR: ['|', 6], BXOR: ['~', 7], SHL: ['<<', 11], SHR: ['>>', 11], CONCAT: ['..', 11.5] };
  const upn = (n: number) => f.upvals[n]?.name || `up${n}`;
  // Noms des registres : variables locales connues, sinon rN
  const names = new Map<number, string>();
  const act: { name: string; reg: number; start: number; end: number }[] = [];
  { const live: typeof act = []; for (const l of f.locals) { for (let i = live.length - 1; i >= 0; i--) if (live[i].end <= l.start) live.splice(i, 1); const used = new Set(live.map((x) => x.reg)); let r = 0; while (used.has(r)) r++; const e = { name: l.name, reg: r, start: l.start, end: l.end }; live.push(e); act.push(e); } }
  for (let r = 0; r < f.stack + 2; r++) { const c = act.filter((x) => x.reg === r && /^[A-Za-z_]\w*$/.test(x.name)); const u = [...new Set(c.map((x) => x.name))]; names.set(r, u.length === 1 && ![...names.values()].includes(u[0]) ? u[0] : r < f.params ? `p${r + 1}` : `r${r}`); }
  const nm = (r: number) => names.get(r) ?? `r${r}`;
  const lead = new Set<number>([0]);
  const skip = (i: LI) => /^(EQ|LT|LE|TEST|TESTSET|EQK|EQI|LTI|LEI|GTI|GEI)$/.test(i.op);
  for (const i of ins) { const t = luaTarget(file, i); if (t !== null) { lead.add(t); lead.add(i.pc + 1); } if (skip(i)) { lead.add(i.pc + 1); lead.add(i.pc + 2); } if (/^(RETURN|RETURN0|RETURN1|TAILCALL)$/.test(i.op)) lead.add(i.pc + 1); if ((i.op === 'LOADBOOL' && i.c) || i.op === 'LFALSESKIP') { lead.add(i.pc + 2); lead.add(i.pc + 1); } if (i.op === 'TFORLOOP' && v === '5.1') { lead.add(i.pc + 1); lead.add(i.pc + 2); } if (i.op === 'TFORCALL') lead.add(i.pc); if (i.op === 'FORLOOP') lead.add(i.pc); }
  const starts = [...lead].filter((x) => x < ins.length).sort((a, b) => a - b), blocks = new Map<number, RBlock>();
  let open = -1;
  starts.forEach((s, n) => {
    const e = starts[n + 1] ?? ins.length, rb: RBlock = { id: s, ins: [], term: e < ins.length ? { k: 'goto', to: e } : { k: 'end' } };
    const R = (x: Partial<RIns> & { text: RIns['text'] }) => rb.ins.push({ def: [], uses: [], ...x });
    const rk = (n: number): { u: number[]; t: (a: string) => string; p: number } => (n & 256 && !v54 ? { u: [], t: () => ks(n & 255), p: 20 } : { u: [n], t: (a) => a, p: 0 });
    const get2 = (a: number, x: number, y: number, f2: (p: string, q: string) => string, o: Partial<RIns>) => { const X = rk(x), Y = rk(y); R({ def: [a], uses: [...X.u, ...Y.u], text: (z) => { let k = 0; const p = X.u.length ? z[k++] : X.t(''), q = Y.u.length ? z[k++] : Y.t(''); return f2(p, q); }, ...o, need: [...(X.u.length ? [o.need?.[0] ?? 0] : []), ...(Y.u.length ? [o.need?.[1] ?? 0] : [])] }); };
    for (let pc = s; pc < e; pc++) {
      const i = ins[pc], A = i.a, t = luaTarget(file, i);
      switch (i.op) {
        case 'MOVE': R({ def: [A], uses: [i.b], text: (a) => a[0] }); break;
        case 'LOADK': R({ def: [A], text: () => ks(i.bx), remat: true }); break;
        case 'LOADI': R({ def: [A], text: () => String(i.sbx), remat: true }); break;
        case 'LOADF': R({ def: [A], text: () => `${i.sbx}.0`, remat: true }); break;
        case 'LOADKX': R({ def: [A], text: () => ks(ins[pc + 1]?.ax ?? 0) }); pc++; break;
        case 'LOADTRUE': R({ def: [A], text: () => 'true', remat: true }); break; case 'LOADFALSE': R({ def: [A], text: () => 'false', remat: true }); break;
        case 'LFALSESKIP': R({ def: [A], text: () => 'false', remat: true }); rb.term = { k: 'goto', to: pc + 2 }; break;
        case 'LOADBOOL': R({ def: [A], text: () => (i.b ? 'true' : 'false'), remat: true }); if (i.c) rb.term = { k: 'goto', to: pc + 2 }; break;
        case 'LOADNIL': { const last = v === '5.1' ? i.b : A + i.b; for (let r = A; r <= last; r++) R({ def: [r], text: () => 'nil', remat: true }); break; }
        case 'GETUPVAL': R({ def: [A], text: () => upn(i.b), read: true }); break;
        case 'SETUPVAL': R({ uses: [A], text: (a) => `${upn(i.b)} = ${a[0]}`, stmt: true, effect: true }); break;
        case 'GETGLOBAL': R({ def: [A], text: () => { const s2 = K(i.bx); return s2 instanceof LuaStr && isName(str(s2.s)) ? str(s2.s) : `_G[${ks(i.bx)}]`; }, read: true }); break;
        case 'SETGLOBAL': R({ uses: [A], text: (a) => { const s2 = K(i.bx); return `${s2 instanceof LuaStr && isName(str(s2.s)) ? str(s2.s) : `_G[${ks(i.bx)}]`} = ${a[0]}`; }, stmt: true, effect: true }); break;
        case 'GETTABUP': { const env = upn(i.b) === '_ENV' || (!f.upvals[i.b]?.name && i.b === 0); if (v54 || i.c & 256) { const k = K(v54 ? i.c : i.c & 255); R({ def: [A], text: () => (env && k instanceof LuaStr && isName(str(k.s)) ? str(k.s) : key(upn(i.b), k)), read: true, p: 18 }); } else R({ def: [A], uses: [i.c], text: (a) => `${upn(i.b)}[${a[0]}]`, read: true, p: 18 }); break; }
        case 'SETTABUP': { const env = upn(A) === '_ENV' || (!f.upvals[A]?.name && A === 0), kb = K(v54 ? i.b : i.b & 255), L = v54 || i.b & 256 ? (env && kb instanceof LuaStr && isName(str(kb.s)) ? str(kb.s) : key(upn(A), kb)) : null; const C = v54 ? (i.k ? { u: [], t: () => ks(i.c) } : { u: [i.c], t: (x: string) => x }) : rk(i.c); R({ uses: [...(L ? [] : [i.b]), ...C.u], text: (a) => `${L ?? `${upn(A)}[${a[0]}]`} = ${C.u.length ? a[a.length - 1] : C.t('')}`, stmt: true, effect: true }); break; }
        case 'GETTABLE': if (v54) R({ def: [A], uses: [i.b, i.c], need: [18], p: 18, text: (a) => `${a[0]}[${a[1]}]`, read: true }); else if (i.c & 256) { const k = K(i.c & 255); R({ def: [A], uses: [i.b], need: [18], p: 18, text: (a) => key(a[0], k), read: true }); } else R({ def: [A], uses: [i.b, i.c], need: [18], p: 18, text: (a) => `${a[0]}[${a[1]}]`, read: true }); break;
        case 'GETI': R({ def: [A], uses: [i.b], need: [18], p: 18, text: (a) => `${a[0]}[${i.c}]`, read: true }); break;
        case 'GETFIELD': R({ def: [A], uses: [i.b], need: [18], p: 18, text: (a) => key(a[0], K(i.c)), read: true }); break;
        case 'SETTABLE': if (v54) { const C = i.k ? null : i.c; R({ uses: [A, i.b, ...(C === null ? [] : [C])], need: [18], text: (a) => `${a[0]}[${a[1]}] = ${C === null ? ks(i.c) : a[2]}`, stmt: true, effect: true }); } else { const B = rk(i.b), C = rk(i.c), kb = i.b & 256 ? K(i.b & 255) : null; R({ uses: [A, ...B.u, ...C.u], need: [18], text: (a) => { let q = 1; const o = kb !== null || i.b & 256 ? key(a[0], kb) : `${a[0]}[${a[q++]}]`; return `${o} = ${C.u.length ? a[q] : C.t('')}`; }, stmt: true, effect: true }); } break;
        case 'SETI': case 'SETFIELD': { const C = i.k ? null : i.c; R({ uses: [A, ...(C === null ? [] : [C])], need: [18], text: (a) => `${i.op === 'SETI' ? `${a[0]}[${i.b}]` : key(a[0], K(i.b))} = ${C === null ? ks(i.c) : a[1]}`, stmt: true, effect: true }); break; }
        case 'NEWTABLE': R({ def: [A], text: () => '{}' }); if (v54 && ins[pc + 1]?.op === 'EXTRAARG') pc++; break;
        case 'SELF': { const kc = v54 ? (i.k ? K(i.c) : null) : i.c & 256 ? K(i.c & 255) : null; R({ def: [A + 1], uses: [i.b], text: (a) => a[0] }); R({ def: [A], uses: [A + 1, ...(kc === null ? [i.c] : [])], need: [18], p: 18, text: (a) => (kc instanceof LuaStr && isName(str(kc.s)) ? `${a[0]}:${str(kc.s)}` : `${a[0]}[${kc === null ? a[1] : luaK(kc)}]`), read: true }); break; }
        case 'ADDI': R({ def: [A], uses: [i.b], need: [12], p: 12, text: (a) => { const q = i.c - 127; return q < 0 ? `${a[0]} - ${-q}` : `${a[0]} + ${q}`; } }); break;
        case 'SHRI': R({ def: [A], uses: [i.b], need: [11], p: 11, text: (a) => `${a[0]} >> ${i.c - 127}` }); break; case 'SHLI': R({ def: [A], uses: [i.b], need: [12], p: 11, text: (a) => `${i.c - 127} << ${a[0]}` }); break;
        case 'ADDK': case 'SUBK': case 'MULK': case 'MODK': case 'POWK': case 'DIVK': case 'IDIVK': case 'BANDK': case 'BORK': case 'BXORK': { const [sy, p] = P[i.op.slice(0, -1)]; R({ def: [A], uses: [i.b], need: [p], p, text: (a) => `${a[0]} ${sy} ${ks(i.c)}` }); break; }
        case 'ADD': case 'SUB': case 'MUL': case 'DIV': case 'IDIV': case 'MOD': case 'POW': case 'BAND': case 'BOR': case 'BXOR': case 'SHL': case 'SHR': { const [sy, p] = P[i.op]; get2(A, i.b, i.c, (x, y) => `${x} ${sy} ${y}`, { p, need: [p, p + 1], effect: false }); break; }
        case 'MMBIN': case 'MMBINI': case 'MMBINK': case 'VARARGPREP': case 'EXTRAARG': case 'CLOSE': break;
        case 'TBC': R({ uses: [A], text: (a) => `-- à fermer : ${a[0]}`, stmt: true }); break;
        case 'UNM': R({ def: [A], uses: [i.b], need: [15], p: 15, text: (a) => `-${a[0]}` }); break; case 'BNOT': R({ def: [A], uses: [i.b], need: [15], p: 15, text: (a) => `~${a[0]}` }); break; case 'NOT': R({ def: [A], uses: [i.b], need: [15], p: 15, text: (a) => `not ${a[0]}` }); break; case 'LEN': R({ def: [A], uses: [i.b], need: [15], p: 15, text: (a) => `#${a[0]}`, read: true }); break;
        case 'CONCAT': { const from = v54 ? A : i.b, to = v54 ? A + i.b - 1 : i.c; const u = Array.from({ length: to - from + 1 }, (_, q) => from + q); R({ def: [A], uses: u, need: u.map(() => 12), p: 11.5, text: (a) => a.join(' .. '), effect: false }); break; }
        case 'CALL': case 'TAILCALL': {
          const last = i.b === 0 ? open : A + i.b - 1, args = Array.from({ length: Math.max(0, last - A) }, (_, q) => A + 1 + q), tail = i.op === 'TAILCALL';
          const tx = (a: string[]) => { const m = /:\w+$/.test(a[0]); return `${/^[\w.:\[\]"']+$|\)$/.test(a[0]) ? a[0] : `(${a[0]})`}(${a.slice(m ? 2 : 1).join(', ')})`; };
          if (tail) { rb.term = { k: 'end', ins: { def: [], uses: [A, ...args], text: (a) => `return ${tx(a)}` } }; open = -1; break; }
          const nr = i.c - 1;
          if (nr === 0) R({ uses: [A, ...args], need: [18], text: tx, stmt: true, effect: true });
          else { R({ def: nr < 0 ? [A] : Array.from({ length: nr }, (_, q) => A + q), uses: [A, ...args], need: [18], text: tx, effect: true }); }
          open = nr < 0 ? A : -1;
          break;
        }
        case 'RETURN': { const last = i.b === 0 ? open : A + i.b - 2, u = Array.from({ length: Math.max(0, last - A + 1) }, (_, q) => A + q); rb.term = { k: 'end', ins: { def: [], uses: u, text: (a) => `return${a.length ? ' ' + a.join(', ') : ''}` } }; open = -1; break; }
        case 'RETURN0': rb.term = { k: 'end', ins: { def: [], uses: [], text: () => 'return' } }; break;
        case 'RETURN1': rb.term = { k: 'end', ins: { def: [], uses: [A], text: (a) => `return ${a[0]}` } }; break;
        case 'VARARG': { const n2 = (v54 ? i.c : i.b) - 1; R({ def: n2 < 0 ? [A] : Array.from({ length: n2 }, (_, q) => A + q), text: () => '...', effect: n2 > 1 }); open = n2 < 0 ? A : -1; break; }
        case 'SETLIST': { const n2 = i.b === 0 ? open - A : i.b, base = v54 ? i.c + (i.k ? (ins[pc + 1]?.ax ?? 0) * 256 : 0) : ((i.c || (ins[pc + 1]?.raw ?? 1)) - 1) * 50; const u = Array.from({ length: Math.max(0, n2) }, (_, q) => A + 1 + q); R({ uses: [A, ...u], text: (a) => `${a[0]} = { ${a.slice(1).join(', ')} }${base ? ` -- à partir de l'indice ${base + 1}` : ''}`, stmt: true, effect: true }); if (!v54 && i.c === 0) pc++; open = -1; break; }
        case 'CLOSURE': { const p = f.protos[i.bx]; R({ def: [A], text: () => `function_${p?.id.replace(/\./g, '_')}` }); if (v === '5.1' && p) for (let q = 0; q < p.upvals.length; q++) { const x = ins[pc + 1 + q]; if (x && !p.upvals[q].name) p.upvals[q].name = x.op === 'MOVE' ? nm(x.b) : upn(x.b); } if (v === '5.1' && p) pc += p.upvals.length; break; }
        case 'JMP': rb.term = { k: 'goto', to: t! }; break;
        case 'FORPREP': { rb.term = { k: 'goto', to: v54 ? t! - 1 : t! }; R({ def: [A + 3], uses: [A, A + 1, A + 2], text: (a) => `\u0003${a[0]}, ${a[1]}${a[2] === '1' ? '' : `, ${a[2]}`}`, effect: true, stmt: false }); rb.ins[rb.ins.length - 1] = { def: [], uses: [A, A + 1, A + 2], text: (a) => `${nm(A + 3)} = \u0003${a[0]}, ${a[1]}${a[2] === '1' ? '' : `, ${a[2]}`}`, stmt: true, effect: true }; break; }
        case 'FORLOOP': rb.term = { k: 'if', cond: { def: [A + 3], uses: [], text: () => `\u0002for ${nm(A + 3)}` }, then: t!, else: pc + 1 }; break;
        case 'TFORPREP': rb.term = { k: 'goto', to: t! }; break;
        case 'TFORCALL': { const nvars = i.c, vs = Array.from({ length: nvars }, (_, q) => A + (v54 ? 4 : 3) + q), lp = ins[pc + 1]; rb.term = { k: 'if', cond: { def: vs, uses: [A, A + 1, A + 2], text: (a) => `\u0002for ${vs.map(nm).join(', ')} in ${a[1] === 'nil' && a[2] === 'nil' ? a[0] : a.join(', ')}` }, then: luaTarget(file, lp)!, else: pc + 2 }; pc++; break; }
        case 'TFORLOOP': if (v === '5.1') { const vs = Array.from({ length: i.c }, (_, q) => A + 3 + q), jp = ins[pc + 1]; rb.term = { k: 'if', cond: { def: vs, uses: [A, A + 1, A + 2], text: (a) => `\u0002for ${vs.map(nm).join(', ')} in ${a.join(', ')}` }, then: luaTarget(file, jp)!, else: pc + 2 }; pc++; } break;
        case 'EQ': case 'LT': case 'LE': case 'EQK': case 'EQI': case 'LTI': case 'LEI': case 'GTI': case 'GEI': case 'TEST': case 'TESTSET': {
          const C: Record<string, string> = { EQ: '==', LT: '<', LE: '<=', EQK: '==', EQI: '==', LTI: '<', LEI: '<=', GTI: '>', GEI: '>=' }, want = v54 ? i.k : /TEST/.test(i.op) ? i.c : A;
          let cond: RIns;
          if (i.op === 'TEST') cond = { def: [], uses: [A], text: (a) => a[0] };
          else if (i.op === 'TESTSET') cond = { def: [], uses: [i.b], text: (a) => a[0] };
          else if (/I$/.test(i.op)) cond = { def: [], uses: [A], need: [10], text: (a) => `${a[0]} ${C[i.op]} ${i.b - 127}` };
          else if (i.op === 'EQK') cond = { def: [], uses: [A], need: [10], text: (a) => `${a[0]} == ${ks(i.b)}` };
          else { const X = v54 ? { u: [A], t: (z: string) => z } : rk(i.b), Y = v54 ? { u: [i.b], t: (z: string) => z } : rk(i.c); cond = { def: [], uses: [...X.u, ...Y.u], need: [10, 10], text: (a) => { let q = 0; const x = X.u.length ? a[q++] : X.t(''), y = Y.u.length ? a[q] : Y.t(''); return `${x} ${C[i.op]} ${y}`; } }; }
          // si (cond) ~= want alors pc++ : le saut suivant est pris quand cond == want
          const base = cond.text;
          if (!want) cond = { ...cond, text: (a) => `!(${base(a)})` };
          rb.term = { k: 'if', cond, then: pc + 1, else: pc + 2 };
          if (i.op === 'TESTSET') { const jb = pc + 1; void jb; rb.ins.push({ def: [A], uses: [i.b], text: (a) => a[0] }); cond.uses = [A]; }
          break;
        }
        default: R({ text: () => `-- ${i.op} ${A} ${i.b} ${i.c}`, stmt: true });
      }
    }
    blocks.set(s, rb);
  });
  let body: string[];
  try { body = structureRegisters(blocks, 0, [], { name: nm, assign: (_r, n2, e) => `${n2} = ${e}` }); } catch (e: any) { body = [`-- ${e.message}`, ...luaDis(file, f).split('\n').map((l) => '-- ' + l)]; }
  const lua = toLua(body);
  if (lua[lua.length - 1]?.trim() === 'return') lua.pop();
  const I = '  '.repeat(depth), ps = [...Array.from({ length: f.params }, (_, r) => nm(r)), ...(f.vararg ? ['...'] : [])];
  let text = lua.map((l) => I + '  ' + l).join('\n');
  // Fonctions internes insérées à leur point de création
  for (const p of f.protos) { const tag = `function_${p.id.replace(/\./g, '_')}`; const code = luaDecompile(file, p, 0), n2 = code.indexOf('\n'), head = n2 < 0 ? code : code.slice(0, n2), rest = n2 < 0 ? '' : code.slice(n2 + 1); const re = new RegExp(`\\b${tag}\\b`); const at = text.search(re); if (at >= 0) { const ls = text.lastIndexOf('\n', at) + 1, ind = text.slice(ls).match(/^\s*/)![0]; text = text.slice(0, at) + head + '\n' + rest.split('\n').map((l) => ind + l).join('\n') + text.slice(at + tag.length); } else text += `\n-- non rattachée\n${code}`; }
  const decl = new Set<string>();
  for (const l of lua) { const m = l.match(/^\s*(r\d+|[A-Za-z_]\w*) = /); if (m && [...names].some(([r, x]) => x === m[1] && r >= f.params)) decl.add(m[1]); }
  return `function(${ps.join(', ')})${f.source && depth === 0 ? ` -- ${f.source}:${f.line}` : ''}\n${decl.size ? `${I}  local ${[...decl].join(', ')}\n` : ''}${text}\n${I}end`;
}
/** Syntaxe à accolades → Lua. */
function toLua(body: string[]): string[] {
  const op = (c: string): string => { let out = '', i = 0; while (i < c.length) { if (c[i] === '"') { let j = i + 1; while (j < c.length && c[j] !== '"') { if (c[j] === '\\') j++; j++; } out += c.slice(i, j + 1); i = j + 1; continue; } if (c.startsWith('!=', i)) { out += '~='; i += 2; } else if (c[i] === '!') { out += 'not '; i++; } else if (c.startsWith('&&', i)) { out += 'and'; i += 2; } else if (c.startsWith('||', i)) { out += 'or'; i += 2; } else out += c[i++]; } return out; };
  const out: string[] = [], fors: string[] = [];
  for (const l of body) {
    const ind = l.match(/^\s*/)![0], s = l.trim();
    let m: RegExpMatchArray | null;
    if ((m = s.match(/^(\w+) = \u0003(.*)$/s))) { fors.push(m[2]); continue; }
    if ((m = s.match(/^while \(\u0002(for .*)\) \{$/s))) { const h = m[1]; if (/ in /.test(h)) out.push(`${ind}${h} do`); else out.push(`${ind}${h} = ${fors.pop() ?? '…'} do`); continue; }
    if (/^do \{$/.test(s)) { out.push(`${ind}repeat`); continue; }
    if ((m = s.match(/^\} while \((.*)\);$/s))) { if (m[1].startsWith('\u0002for')) out.push(`${ind}until false -- boucle for`); else out.push(`${ind}until not (${op(m[1])})`); continue; }
    if ((m = s.match(/^while \((.*)\) \{$/s))) { out.push(`${ind}while ${op(m[1])} do`); continue; }
    if ((m = s.match(/^if \((.*)\) \{$/s))) { out.push(`${ind}if ${op(m[1])} then`); continue; }
    if ((m = s.match(/^\} else if \((.*)\) \{$/s))) { out.push(`${ind}elseif ${op(m[1])} then`); continue; }
    if (s === '} else {') { out.push(`${ind}else`); continue; }
    if (s === '}') { out.push(`${ind}end`); continue; }
    if (s === 'continue;') { out.push(`${ind}goto continue`); continue; }
    if (s === 'break;') { out.push(`${ind}break`); continue; }
    if ((m = s.match(/^goto (L\d+);$/))) { out.push(`${ind}goto ${m[1]}`); continue; }
    if ((m = s.match(/^(L\d+):$/))) { out.push(`${ind}::${m[1]}::`); continue; }
    out.push(ind + s);
  }
  return out;
}
export const isLua = (b: Uint8Array) => b[0] === 0x1b && ((b[1] === 0x4c && b[2] === 0x75 && b[3] === 0x61) || (b[1] === 0x4c && b[2] === 0x4a));
