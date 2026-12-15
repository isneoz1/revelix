// Decompilation service: assembles the context of a function, queries the embedded Ghidra
// engine and formats the result (names, strings, addresses per line).
import { GhidraEngine, type ExecOptions } from '../engines/ghidra/engine.ts';
import { buildState, fnAlias, type StateFn, type StateData } from '../engines/ghidra/state.ts';
import { language, riscvCsr } from '../engines/sleigh/languages.ts';
import { unescapeXml } from '../util/xml.ts';
import { Program } from './program.ts';
import { Analysis, XK, type Func } from './analyze.ts';
import { stringAt } from './strings.ts';
import { demangle } from './demangle.ts';
import { panicArity } from '../rust/protos.ts';
import type { CType, FuncType } from './ctypes.ts';
import { escapeRegExp } from '../util/bin.ts';
import { cutText, plural } from '../util/cut.ts';
import { cutTail } from '../util/scan.ts';

export interface DecLine { text: string; addr?: number }
export interface Decompiled {
  addr: number; name: string; signature: string; c: string; lines: DecLine[]; callees: { addr: number; name: string }[]; strings: { addr: number; text: string }[];
  locals: { name: string; type: string }[]; params: { name: string; type: string }[]; returnType: string; warnings: string[]; ms: number; pcode?: string;
  /** Starts of the blocks the engine discarded (conditions always false from this entry). */
  unreachable: number[];
  /** Functions cited in the pseudo-code. */
  refs: Set<number>;
}
/** User annotations applied to the decompilation. */
export interface FuncNotes { proto?: string; vars?: { name: string; newName?: string; type?: string }[]; comments?: { addr: number; text: string }[]; noreturn?: boolean; forceGoto?: { from: number; to: number }[]; indirect?: { call: number; target: number }[] }
export interface NoteSource { func(a: number): FuncNotes | undefined; dataType(a: number): { name?: string; type?: string } | undefined }

/** Short name (without parameters or return type) of a demangled name. */
/** Dummy code of an external symbol, per processor: call to the address + 8, then return. */
const EXT_CODE: Record<string, number[]> = { x86: [0xe8, 3, 0, 0, 0, 0xc3], AARCH64: [2, 0, 0, 0x94, 0xc0, 3, 0x5f, 0xd6], ARM: [0, 0, 0, 0xeb, 0x1e, 0xff, 0x2f, 0xe1], RISCV: [0xef, 0, 0x80, 0, 0x67, 0x80, 0, 0], Loongarch: [0, 8, 0, 0x54, 0x20, 0, 0, 0x4c] };
const NONWORD = /[^A-Za-z0-9_]/g;
export function shortName(n: string): string {
  const d = demangle(n) ?? n;
  if (!/[(<]/.test(d)) return d;
  let depth = 0, cut = d.length;
  for (let i = 0; i < d.length; i++) {
    const c = d[i];
    if (c === '<') { if (/operator<?$/.test(d.slice(0, i))) continue; depth++; } else if (c === '>') { if (d[i - 1] === '-' || /operator>?$/.test(d.slice(0, i))) continue; depth = Math.max(0, depth - 1); } else if (c === '(' && depth === 0) { if (d.startsWith('(anonymous namespace)', i)) { i += 20; continue; } if (/operator$/.test(d.slice(0, i))) { i++; continue; } cut = i; break; }
  }
  let s = d.slice(0, cut).trim();
  // Removes the return type and qualifiers before the name
  depth = 0;
  for (let i = s.length - 1; i >= 0; i--) {
    const c = s[i];
    if (c === '>') depth++; else if (c === '<') depth--; else if (c === ' ' && depth === 0 && !/operator\s*$/.test(s.slice(0, i + 1)) && !/operator /.test(s.slice(i - 9 < 0 ? 0 : i - 9)) && !s.startsWith('(anonymous', i - 10 < 0 ? 0 : i - 10) && !/(anonymous|for|to|thunk|type|closure|\{shim|as|dyn|mut|impl|-|\+)$/.test(s.slice(0, i))) { s = s.slice(i + 1); break; }
  }
  return s || d;
}

export class Decompiler {
  readonly prog: Program;
  readonly an: Analysis;
  readonly engine: GhidraEngine;
  notes?: NoteSource;
  /** Special data symbols (Rust locations, formats…). */
  extra?: (a: number, kind: number) => { name: string; type: CType } | undefined;
  #cache = new Map<string, Decompiled>();
  #ext = new Map<number, number>();
  #extBase: number;
  #ro: { start: bigint; end: bigint }[];
  /** Jumps to a return thunk, turned back into “ret”: no longer tail calls. */
  #rets = new Set<number>();
  #lang;

  constructor(an: Analysis, notes?: NoteSource) {
    this.an = an;
    this.prog = an.prog;
    this.notes = notes;
    const p = this.prog;
    this.#lang = language(p.arch.lang);
    // Relocated image: the pointers fixed up by the loader must be visible to the decompiler.
    const byStart = [...p.ptrs.entries()];
    const segs = p.segs.map((s) => ({ s, data: s.data as Uint8Array, copied: false }));
    const find = (a: number) => segs.find((x) => a >= x.s.start && a < x.s.end);
    let lastSeg: (typeof segs)[0] | undefined;
    for (const [a, t] of byStart) {
      const g = lastSeg && a >= lastSeg.s.start && a < lastSeg.s.end ? lastSeg : find(a);
      if (!g) continue;
      lastSeg = g;
      const o = a - g.s.start, n = p.psize;
      if (!g.copied) { const c = new Uint8Array(new SharedArrayBuffer(Math.max(g.s.data.length, Math.min(g.s.end - g.s.start, 64 << 20)))); c.set(g.s.data.subarray(0, c.length)); g.data = c; g.copied = true; }
      if (o + n > g.data.length) continue;
      const v = p.va(t), dv = new DataView(g.data.buffer, g.data.byteOffset, g.data.length);
      if (n === 8) dv.setBigUint64(o, v, p.arch.le); else if (n === 4) dv.setUint32(o, Number(v & 0xffffffffn), p.arch.le); else dv.setUint16(o, Number(v & 0xffffn), p.arch.le);
    }
    // Reload of the table pointer (TOC, gp) after a call: its value does not change within the module
    const reload = p.arch.lang.startsWith('PowerPC') && p.arch.bits === 64 ? (w: number) => w === 0xe8410018 || w === 0xe8410028 : p.arch.lang.startsWith('MIPS') && an.tracked({ addr: 0 } as Func).some((x) => x.name === 'gp') ? (w: number) => w >>> 16 === 0x8fbc || w >>> 16 === 0xdfbc : null;
    if (reload) for (const g of segs) {
      if (!g.s.x) continue;
      const dv = new DataView(g.data.buffer, g.data.byteOffset, g.data.length), nop = p.arch.lang.startsWith('MIPS') ? 0 : 0x60000000, hits: number[] = [];
      for (let o = 0; o + 4 <= g.data.length; o += 4) if (reload(dv.getUint32(o, p.arch.le))) hits.push(o);
      if (!hits.length) continue;
      if (!g.copied) { const c = new Uint8Array(new SharedArrayBuffer(g.s.data.length)); c.set(g.s.data); g.data = c; g.copied = true; }
      const w = new DataView(g.data.buffer, g.data.byteOffset, g.data.length);
      for (const o of hits) w.setUint32(o, nop, p.arch.le);
    }
    // Retpolines: the kernel itself puts the real instruction back at boot (ret, call rax, jmp r11…), and so does this copy
    if (p.arch.cpu === 'x64' || p.arch.cpu === 'x86') for (const [nm, at] of p.byName) {
      const t = /^(?:(__x86_return_thunk|(?:zen_untrain|srso|srso_alias|retbleed|its)_return_thunk)|__x86_indirect_(?:its_|call_|jump_)?thunk_([re]?\w+)|__llvm_retpoline_(\w+))$/.exec(nm), reg = t && (t[2] ?? t[3]);
      if (!t) continue;
      const r = reg ? ['ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di', '8', '9', '10', '11', '12', '13', '14', '15'].indexOf(reg.replace(/^[re]/, '')) : -1;
      if (reg && r < 0) continue;
      for (const x of an.xrefs.toRange(at)) {
        const g = find(x.from); if (!g?.s.x) continue;
        let o = x.from - g.s.start; const d = g.s.data, o0 = o; while (o - o0 < 3 && d[o] === 0x2e) o++;
        const call = d[o] === 0xe8; if ((!call && d[o] !== 0xe9) || (call && !reg) || o + 5 > d.length) continue;
        if (!g.copied) { const c = new Uint8Array(new SharedArrayBuffer(g.s.data.length)); c.set(g.s.data); g.data = c; g.copied = true; }
        if (!reg) this.#rets.add(x.from);
        g.data.fill(call ? 0x90 : 0xcc, o0, o + 5); g.data.set(!reg ? [0xc3] : [...(r > 7 ? [0x41] : []), 0xff, (call ? 0xd0 : 0xe0) + (r & 7)], o0);
      }
    }
    const ext = segs.find((x) => x.s.name === '.extern'), code = ext ? EXT_CODE[p.arch.lang.split(':')[0]] ?? (p.arch.cpu === 'arm64' ? EXT_CODE.AARCH64 : undefined) : undefined;
    if (ext && code) { const n = ext.s.end - ext.s.start, c = new Uint8Array(new SharedArrayBuffer(n)); for (let o = 0; o + 16 <= n; o += 16) c.set(code, o); ext.data = c; }
    const ws = this.#wordSize();
    const wide = segs.some((x) => p.va(x.s.end) > 1n << 52n);
    this.engine = new GhidraEngine(p.arch.lang, p.arch.compiler, { segments: [...segs.map((x) => ({ off: wide ? p.va(x.s.start) : Number(p.va(x.s.start)) * ws, data: share(x.data), len: x.data.length })), ...this.#bss()], size: wide ? Number.MAX_SAFE_INTEGER : Number(p.va(p.imageEnd)) * ws + 0x1000 });
    this.#ro = p.segs.filter((s) => !s.w && s.name !== 'HEADER').map((s) => ({ start: p.va(s.start), end: p.va(s.end) }));
    for (const s of p.segs) if (s.w && /relro|^\.got$|\.got\.plt|__DATA_CONST|__got|__auth_got|\.data\.rel\.ro|\.idata/.test(s.name)) this.#ro.push({ start: p.va(s.start), end: p.va(s.end) });
    // Slots filled at load time (imports, symbolic relocations, guards): never constants.
    const live = new Set<number>(p.importAt.keys());
    for (const r of p.elf?.relocs ?? []) if (!p.ptrs.has(r.off)) live.add(r.off);
    for (let i = 0; i < an.xrefs.n; i++) if (an.xrefs.kind[i] === XK.WRITE) { const a = an.xrefs.to[i], s = p.seg(a); if (s && !s.x) live.add(a); }
    const lc = p.pe?.loadConfig;
    for (const k of ['guardCFCheck', 'guardCFDispatch', 'guardXFGCheck', 'guardXFGDispatch', 'guardXFGTableDispatch', 'securityCookie', 'guardMemcpy', 'castGuard']) { const v = lc?.[k]; if (v) { const a = p.toOff(BigInt(v)); if (a > 0) live.add(a); } }
    if (live.size) {
      const l = [...live].filter((x) => { const v = p.va(x); return this.#ro.some((r) => v >= r.start && v < r.end); }).sort((x, y) => x - y), runs: [number, number][] = [];
      for (const a of l) { const t = runs[runs.length - 1]; if (t && a - t[1] <= p.psize * 4) t[1] = a + p.psize; else runs.push([a, a + p.psize]); }
      const out: { start: bigint; end: bigint }[] = [];
      for (const r of this.#ro) { let at = r.start; for (const [x, y] of runs) { const s = p.va(x), e = p.va(y); if (e <= at || s >= r.end) continue; if (s > at) out.push({ start: at, end: s }); at = e; } if (at < r.end) out.push({ start: at, end: r.end }); }
      this.#ro = out;
    }
    const end = p.imageEnd;
    this.#extBase = p.arch.bits === 64 ? Math.ceil((end + 0x100000) / 0x100000) * 0x100000 : p.arch.bits === 16 ? 0xff00 : end < 0xee000000 ? 0xee000000 : 0x1000;
  }
  #wordSize() { return 1; }
  #bss() { return [] as { off: number; data: Uint8Array; len: number }[]; }

  /** Prototypes inferred from the body of non-returning functions: otherwise their last arguments escape the engine. */
  #learned = new Map<number, FuncType | null>();
  /** Single queue: learning is sequential, callees first (no cross-waiting possible). */
  #learnTail: Promise<void> = Promise.resolve();
  async #learn(f: Func, opts: ExecOptions) {
    const p = this.prog, an = this.an;
    if (p.arch.cpu === 'x86' || p.arch.cpu === 'x16' || p.arch.bits < 32) return;
    const order: number[] = [], seen = new Set<number>([f.addr]);
    const visit = (g: Func, depth: number) => {
      for (const c of g.calls) {
        const a = an.funcs.get(c.target)?.thunk ?? c.target, h = an.funcs.get(a);
        if (seen.has(a) || !h || h.size > 6000 || !an.noreturn(a) || p.importAt.has(a) || this.#learned.has(a) || order.length > 40) continue;
        seen.add(a);
        if (depth < 8) visit(h, depth + 1);
        order.push(a);
      }
    };
    visit(f, 0);
    if (!order.length) return;
    const job = this.#learnTail.then(async () => { for (const a of order) if (!this.#learned.has(a)) await this.#learnOne(a, opts); });
    this.#learnTail = job.catch(() => undefined);
    await job;
  }
  async #learnOne(a: number, opts: ExecOptions) {
    const p = this.prog;
    let known = !!this.notes?.func(a)?.proto;
    try { known ||= !!p.protoAt?.(a); } catch { /* unreadable type */ }
    if (known || this.#protoFor(p.symsAt.get(a)?.name ?? this.an.funcs.get(a)!.name)) { this.#learned.set(a, null); return; }
    try {
      const r = await this.decompile(a, { signal: opts.signal, timeoutMs: 6000, noLearn: true }), u = p.types.base.get(p.psize === 8 ? 'undefined8' : 'undefined4')!;
      this.#learned.set(a, r.params.length && r.params.length <= 8 && !r.signature.includes('...') ? { k: 'func', ret: { k: 'void' }, params: r.params.map((x) => ({ name: x.name, type: u })), variadic: false } : null);
    } catch (e: any) { if (opts.signal?.aborted) throw e; this.#learned.set(a, null); }
  }
  #aliases = new Map<string, number>();
  /** Import slot designated by an alias (names that are not C identifiers). */
  aliasSlot(n: string): number | undefined { return this.#aliases.get(n); }
  slotAlias(slot: number): string { return `I${this.prog.va(slot).toString(16)}`; }
  #extAddr(slot: number): number { let a = this.#ext.get(slot); if (a === undefined) { a = this.#extBase + this.#ext.size * 16; this.#ext.set(slot, a); } return a; }
  #arity = new Map<string, FuncType | null>();
  #protoFor(name: string): FuncType | undefined {
    const t = this.prog.types;
    // Rust panic functions: known number of arguments
    if (/^_?_(ZN|R)/.test(name) && this.prog.arch.bits >= 32 && this.prog.arch.cpu !== 'x86') {
      let k = this.#arity.get(name);
      if (k === undefined) { const n = panicArity(shortName(name)), u = t.base.get(this.prog.psize === 8 ? 'undefined8' : 'undefined4')!; k = n === undefined ? null : { k: 'func', ret: { k: 'void' }, params: Array.from({ length: n }, (_, i) => ({ name: `a${i + 1}`, type: u })), variadic: false }; this.#arity.set(name, k); }
      if (k) return k;
    }
    const clean = name.replace(/^_imp__?/, '').replace(/@\d+$/, '').replace(/@@?[A-Z]+_[\d.]+$/, '');
    return t.func(clean) ?? t.func(clean.replace(/^_+/, '')) ?? (/^__\w+_chk$/.test(clean) ? undefined : t.func(clean.replace(/^__isoc\d+_/, '').replace(/^__GI_/, '')));
  }

  /** Builds the decompiler state for a function. */
  buildFor(f: Func, extra?: FuncNotes, rawNames = false, tables: Set<number> = new Set()) {
    const p = this.prog, an = this.an;
    const funcs = new Map<number, StateFn>(), data = new Map<number, StateData>(), externals = new Map<number, { slot: bigint; target: bigint; name: string }>();
    const strings: { addr: number; text: string }[] = [], plainName = (n: string) => (rawNames ? n.replace(NONWORD, '_') : n);
    const notes = extra ?? this.notes?.func(f.addr);
    const addFn = (a: number) => {
      if (funcs.has(a)) return;
      const g = an.funcs.get(a), sym = p.symsAt.get(a), raw = g?.name ?? sym?.name ?? `sub_${p.va(a).toString(16)}`;
      const n = this.notes?.func(a);
      let proto: FuncType | undefined;
      if (n?.proto) { try { proto = p.types.parseProto(n.proto).type; } catch { /* invalid user prototype */ } }
      if (!proto) { try { proto = p.protoAt?.(a); } catch { /* unreadable type */ } }
      proto ??= this.#protoFor(raw) ?? (a === f.addr ? undefined : this.#learned.get(a) ?? undefined);
      funcs.set(a, { addr: p.va(a), name: rawNames ? fnAlias(p.va(a)) : shortName(raw), proto, noreturn: n?.noreturn ?? an.noreturn(a) });
      const second = an.localEntry(a); if (second !== undefined && a !== f.addr) funcs.set(second, { ...funcs.get(a)!, addr: p.va(second), nocode: true });
      // External symbol: its dummy code calls “address + 8”, which has the same name
      if (p.seg(a)?.name === '.extern') funcs.set(a + 8, { ...funcs.get(a)!, addr: p.va(a + 8), nocode: true });
    };
    const addImport = (slot: number) => {
      if (externals.has(slot)) return;
      const m = p.importAt.get(slot);
      if (!m) return;
      const t = this.#extAddr(slot), shown = shortName(m.name);
      // Name that is not an identifier (Rust, C++): replaced by an alias that the Rust translation can read back
      const plain = /^[A-Za-z_]\w*$/.test(shown), nm = rawNames && !plain ? `I${p.va(slot).toString(16)}` : shown;
      if (nm !== shown) this.#aliases.set(nm, slot);
      externals.set(slot, { slot: p.va(slot), target: p.va(t), name: plain ? m.name : nm });
      funcs.set(-slot - 1, { addr: p.va(t), name: nm, nocode: true, proto: this.#protoFor(m.name), noreturn: an.noreturn(slot) });
    };
    addFn(f.addr);
    const self = funcs.get(f.addr)!;
    // The “no return” attribute only serves callers; on the function itself, it disturbs the layout of the engine.
    const never = !!self.noreturn;
    self.noreturn = false;
    if (notes?.proto) { try { self.proto = p.types.parseProto(notes.proto).type; } catch { /* ignored */ } } else if (!p.symsAt.get(f.addr) || !self.proto) self.proto = undefined;
    for (const c of f.calls) if (p.importAt.has(c.target)) addImport(c.target); else if (p.isExec(c.target)) addFn(c.target);
    // Functions reached by a jump: their calls must also be known to the engine.
    const reach = new Set<number>([f.addr]), todo = [...f.tail], far: number[] = [];
    for (let n = 0; todo.length && n < 60; n++) { const t = todo.pop()!; if (reach.has(t)) continue; reach.add(t); const g = an.funcs.get(t); if (!g) continue; addFn(t); for (const c of g.calls) if (p.importAt.has(c.target)) addImport(c.target); else if (p.isExec(c.target) && funcs.size < 4000) addFn(c.target); todo.push(...g.tail); far.push(...g.itails); for (const c of g.calls) if ((c.tail && c.target !== f.addr && an.funcs.has(c.target)) || (g.thunk !== undefined && c.next === undefined)) far.push(c.site); }
    for (const t of f.tail) addFn(t);
    const seen = new Set<number>();
    for (const b of f.blocks) for (const x of an.xrefs.fromRange(b.start, b.end)) {
      if (x.kind === XK.CALL || x.kind === XK.JUMP || x.kind === XK.COND) continue;
      if (seen.has(x.to) || seen.size > 4000) continue;
      seen.add(x.to);
      const ex = this.extra?.(x.to, x.kind);
      if (ex) { data.set(x.to, { addr: p.va(x.to), name: ex.name, type: ex.type }); continue; }
      const d = this.notes?.dataType(x.to);
      if (d?.type) { try { data.set(x.to, { addr: p.va(x.to), name: plainName(d.name ?? `g_${p.va(x.to).toString(16)}`), type: p.types.parseType(d.type) }); continue; } catch { /* unknown type */ } }
      const cf = p.cfstr.get(x.to);
      if (cf !== undefined) { strings.push({ addr: x.to, text: cf }); data.set(x.to, { addr: p.va(x.to), name: `@${JSON.stringify(cf.length > 120 ? cf.slice(0, 117) + '…' : cf)}`, type: { k: 'array', of: p.types.base.get('undefined')!, n: p.psize * 4 } }); continue; }
      const dt = p.dataType.get(x.to);
      if (dt) { try { const ty = dt(); if (ty && p.types.size(ty) > 0) { data.set(x.to, { addr: p.va(x.to), name: plainName(d?.name ?? shortName(p.symsAt.get(x.to)?.name ?? `g_${p.va(x.to).toString(16)}`)), type: ty }); continue; } } catch { /* unreadable type */ } }
      if (p.importAt.has(x.to)) { addImport(x.to); continue; }
      const sg = p.seg(x.to);
      if (an.funcs.has(x.to) || sg?.name === '.extern') { addFn(x.to); continue; }
      if (!sg || sg.name === 'HEADER') continue;
      const st = stringAt(p, x.to, x.kind === XK.ADDR ? 1 : 4);
      if (st && (!sg.x || st.text.length >= 6) && (x.kind === XK.ADDR || st.text.length >= 8)) {
        strings.push({ addr: x.to, text: st.text });
        const w16 = st.enc === 'utf16le', w32 = st.enc === 'utf32le';
        const el: CType = w32 ? p.types.base.get(p.types.abi.wchar === 4 ? 'wchar_t' : 'char32_t')! : w16 ? p.types.base.get(p.types.abi.wchar === 2 ? 'wchar_t' : 'char16_t')! : p.types.base.get('char')!;
        data.set(x.to, { addr: p.va(x.to), name: strName(st.text), type: { k: 'array', of: el, n: w32 ? st.bytes / 4 : w16 ? st.bytes / 2 : st.bytes }, readonly: !sg.w });
        continue;
      }
      // Global pointer to a string
      const tgt = p.ptrs.get(x.to);
      if (tgt !== undefined && x.kind !== XK.ADDR) { const ps = stringAt(p, tgt, 3); if (ps) { strings.push({ addr: tgt, text: ps.text }); data.set(x.to, { addr: p.va(x.to), name: plainName(p.displayName(x.to) ?? `p_${strName(ps.text)}`), type: { k: 'ptr', to: ps.enc === 'utf32le' ? p.types.base.get(p.types.abi.wchar === 4 ? 'wchar_t' : 'char32_t')! : ps.enc === 'utf16le' ? p.types.base.get(p.types.abi.wchar === 2 ? 'wchar_t' : 'char16_t')! : p.types.base.get('char')! } }); continue; } }
      const sym = p.symsAt.get(x.to);
      if (d?.name || (sym && sym.kind !== 'func' && !/^(__imp_|\$|L\d|ltmp)/.test(sym.name))) {
        const name = d?.name ?? shortName(sym!.name).replace(rawNames ? /\W/g : /[^\w$@?:~<>]/g, '_'), sz = sym?.size ?? 0;
        const un = (n: number): CType => p.types.base.get(n === 1 ? 'undefined' : n === 2 ? 'undefined2' : n === 4 ? 'undefined4' : 'undefined8')!;
        data.set(x.to, { addr: p.va(x.to), name: plainName(name), type: sz === 1 || sz === 2 || sz === 4 || sz === 8 ? un(sz) : sz > 8 && sz < 65536 ? { k: 'array', of: p.types.base.get('undefined')!, n: sz } : un(p.psize) });
      }
    }
    const thumb = an.isThumb(f.addr);
    const st = buildState({
      lang: this.#lang, codeSpace: this.#codeSpace(), types: p.types, funcs: [...funcs.values()], data: [...data.values()], externals: [...externals.values()],
      readonly: this.#ro, context: p.arch.cpu === 'arm' ? this.#armContext(f, thumb, reach) : Object.keys(p.context).length ? [{ addr: p.va(p.imageStart), vars: p.context }] : undefined,
      tracked: this.#tracked(f),
      comments: notes?.comments?.map((c) => ({ fn: p.va(f.addr), addr: p.va(c.addr), text: c.text })),
      forceGoto: notes?.forceGoto?.map((g) => ({ fn: p.va(f.addr), from: p.va(g.from), to: p.va(g.to) })),
      tails: f.insns > 1 || far.length || f.stops?.length ? [...new Set([...(f.insns > 1 ? [...f.calls.filter((k) => k.tail && k.target !== f.addr && !this.#rets.has(k.site) && (an.funcs.has(k.target) || p.importAt.has(k.target))).map((k) => k.site), ...f.itails] : []), ...far, ...(f.stops ?? [])])].map((a) => ({ fn: p.va(f.addr), at: p.va(a), ret: false })).concat(this.#armReturns(f, reach)) : this.#armReturns(f, reach),
      tables: [...tables].flatMap((at) => { const j = f.jumpTables.find((x) => x.at === at) ?? an.containing(at)?.jumpTables.find((x) => x.at === at); return j ? [{ fn: p.va(f.addr), at: p.va(j.at), targets: an.switchTargets(j).map((t) => p.va(t)) }] : []; }),
      indirect: [...(notes?.indirect ?? []), ...[...reach].flatMap((a) => (an.funcs.get(a)?.calls ?? []).filter((c) => c.ind && p.isExec(c.target)).map((c) => ({ call: c.site, target: c.target })))].map((g) => ({ fn: p.va(f.addr), call: p.va(g.call), target: p.va(g.target) })),
    });
    return { ...st, strings, notes, funcs, never };
  }
  /** Registers whose value the ABI sets at entry; the values imposed by the processor are repeated. */
  #tracked(f: Func) {
    const p = this.prog, l = this.an.tracked(f);
    if (!l.length) return undefined;
    const base = this.an.sleigh?.tracked ?? [];
    return [{ addr: p.va(f.addr), regs: [...base.filter((b) => !l.some((x) => x.name === b.reg)).map((b) => ({ name: b.reg, val: b.val })), ...l.map((x) => ({ name: x.name, val: p.va(x.val) }))] }];
  }
  /** ARM: “ldr pc, [sp], #4” is a return, which the engine would take for a computed jump. */
  #armReturns(f: Func, reach: Set<number>): { fn: bigint; at: bigint; ret: boolean }[] {
    const p = this.prog, out: { fn: bigint; at: bigint; ret: boolean }[] = [];
    if (p.arch.cpu !== 'arm') return out;
    for (const a of reach) { const g = this.an.funcs.get(a); if (!g || this.an.isThumb(a)) continue; for (const b of g.blocks) if (b.end - b.start >= 4 && (p.num(b.end - 4, 4) & 0x0fffffff) === 0x049df004) out.push({ fn: p.va(f.addr), at: p.va(b.end - 4), ret: true }); }
    return out;
  }
  /** ARM: a mode change propagates up to the next explicit point; so each decoded block carries one. */
  #armContext(f: Func, thumb: boolean, reach: Set<number>) {
    const p = this.prog, pts = new Map<number, number>([[p.imageStart, thumb ? 1 : 0]]);
    for (const a of reach) { const g = this.an.funcs.get(a); if (!g) continue; const m = this.an.isThumb(a) ? 1 : 0; for (const b of g.blocks) { pts.set(b.start, m); if (!pts.has(b.end)) pts.set(b.end, m); } if (pts.size > 20_000) break; }
    for (const b of f.blocks) pts.set(b.start, thumb ? 1 : 0);
    return [...pts].sort((x, y) => x[0] - y[0]).map(([a, m]) => ({ addr: p.va(a), vars: { ...p.context, TMode: m } }));
  }
  #space?: string;
  #codeSpace(): string {
    if (this.#space) return this.#space;
    // The name of the code space varies with the processor (ram, code, CODE, mem…).
    return (this.#space = this.an.sleigh?.codeSpace.name ?? 'ram');
  }

  async decompile(addr: number, opts: ExecOptions & { notes?: FuncNotes; pcode?: boolean; rawNames?: boolean; fresh?: boolean; noLearn?: boolean } = {}): Promise<Decompiled> {
    const f = this.an.funcs.get(addr) ?? this.an.containing(addr) ?? this.an.define(addr);
    const key = `${f.addr}${opts.rawNames ? 'r' : ''}`;
    if (!opts.notes && !opts.fresh && !opts.pcode) { const c = this.#cache.get(key); if (c) return c; }
    const t0 = performance.now(), total = opts.timeoutMs ?? 60_000;
    if (!opts.noLearn) await this.#learn(f, opts);
    let first = new Set<number>(), got: { res: Decompiled; style: string[] };
    try { got = await this.#robust(f, opts, first, [], total); }
    catch (e: any) {
      // A table misread by the engine can make the whole function fail: the analysis's tables are imposed
      first = new Set(f.jumpTables.filter((j) => new Set(j.targets).size > 1).map((j) => j.at));
      if (!first.size || opts.signal?.aborted || /Cancelled|Decompiler closed/.test(e.message)) throw e;
      got = await this.#robust(f, opts, first, [], total);
    }
    let { res, style } = got;
    // Switches that the engine could not resolve (or badly bounded) but that the analysis knows: they are imposed.
    const lost = (r: Decompiled): number[] => r.warnings.flatMap((w) => { const m = w.match(/(?:Could not recover jumptable|Could not emulate address calculation|destinations? removed) at 0x([0-9a-f]+)/); return m ? [this.prog.toOff(BigInt('0x' + m[1]))] : []; });
    const tableAt = (x: number) => f.jumpTables.some((j) => j.at === x) || this.an.containing(x)?.jumpTables.some((j) => j.at === x);
    const all = f.jumpTables.filter((j) => new Set(j.targets).size > 1).map((j) => j.at);
    let force = first;
    for (let pass = 0; pass < 4; pass++) {
      const add = lost(res).filter((x) => !force.has(x) && tableAt(x)), gone = this.#missing(f, res), n0 = lost(res).length;
      if (!add.length && !(gone && all.some((x) => !force.has(x)))) break;
      const tries = [new Set([...force, ...add]), new Set([...force, ...add, ...all])].filter((q, i, l) => q.size > force.size && (i === 0 || q.size > l[0].size));
      let better = false;
      for (const q of tries) {
        try {
          const r = await this.#robust(f, opts, q, style, total * (tries.length > 1 && q === tries[0] ? 0.25 : 0.6)), g2 = this.#missing(f, r.res), l2 = new Set(lost(r.res));
          if (g2 < gone || (g2 === gone && (add.length ? !add.some((x) => l2.has(x)) : true) && l2.size <= n0)) { res = r.res; style = r.style; force = q; better = true; break; }
        } catch (e: any) { if (opts.signal?.aborted || /Cancelled|Decompiler closed/.test(e.message)) throw e; }
      }
      if (!better) break;
    }
    res.ms = performance.now() - t0;
    if (!opts.notes) { if (this.#cache.size > 5000) this.#cache.clear(); this.#cache.set(key, res); }
    return res;
  }
  /** Pathological functions: retry with reduced simplification rather than returning nothing. */
  async #robust(f: Func, opts: ExecOptions & { notes?: FuncNotes; pcode?: boolean; rawNames?: boolean }, force: Set<number>, style: string[], total: number): Promise<{ res: Decompiled; style: string[] }> {
    const OFF = (g: string) => `option currentaction decompile ${g} off`;
    const plans: [string[], number, string][] = [[style, 0.5, '']];
    let err: any, last = '';
    for (let i = 0; i < plans.length; i++) {
      const [pre, share, note] = plans[i];
      try {
        const res = await this.#once(f, { ...opts, timeoutMs: Math.max(4000, total * share) }, force, pre);
        if (note) res.warnings.push(`reduced result (${note}): ${cutText(String(err.message).replace(/\s+/g, ' '), 160)}`);
        return { res, style: pre };
      } catch (e: any) {
        err ??= e;
        last = e.message;
        if (opts.signal?.aborted || /Cancelled|Decompiler closed/.test(last) || /No function selected|Unable to load|prepare the state/.test(last)) break;
        if (i === 0) {
          if (/input varnodes/.test(last)) plans.push([[...style, OFF('fixateproto')], 0.4, 'parameters not normalized']);
          plans.push([[...style, OFF('stackvars')], 0.3, 'stack variables not rebuilt'], [[OFF('stackvars'), OFF('fixateproto')], 0.3, 'raw stack variables and parameters'], [[OFF('analysis')], 0.2, 'minimal simplification'], [[OFF('analysis'), OFF('fixateproto')], 0.2, 'minimal simplification']);
        }
      }
    }
    throw err;
  }
  async #once(f: Func, opts: ExecOptions & { notes?: FuncNotes; pcode?: boolean; rawNames?: boolean }, tables: Set<number>, pre: string[] = []): Promise<Decompiled> {
    const st = this.buildFor(f, opts.notes, opts.rawNames, tables);
    const alias = fnAlias(this.prog.va(f.addr));
    const vars = st.notes?.vars ?? [];
    const fold = process.env.OPSIS_NO_FOLD ? [] : ['option readonly on'];
    pre = [...fold, ...pre];
    const cmds = ['restore /state.xml', ...pre, ...st.cmds, `load function ${alias}`, 'decompile'], base = 1 + pre.length;
    const first = cmds.length;
    const edit: string[] = [];
    for (const v of vars) {
      if (v.type) edit.push(`retype ${v.name} ${v.type.replace(/[;\n]/g, ' ')}`);
      if (v.newName && v.newName !== v.name) edit.push(`rename ${v.name} ${v.newName.replace(/\W/g, '_')}`);
    }
    if (edit.length) cmds.push(...edit, 'decompile');
    cmds.push('print C xml', 'print raw');
    const r = await this.engine.exec(cmds, st.xml, opts);
    const o = r.outs;
    const boot = o[0];
    if (!/successfully loaded/.test(boot)) throw new Error(`The decompiler could not prepare the state: ${cutText(boot, 600)}`);
    const warnings: string[] = [];
    o.slice(base, base + st.cmds.length).forEach((x) => { if (/error|ERROR|Bad|Unknown/i.test(x)) warnings.push(`prototype ignored: ${cutText(x.trim().split('\n')[0], 160)}`); });
    const loadOut = o[base + st.cmds.length], decOut = o[first - 1];
    if (/ERROR|Unable to proceed/i.test(loadOut + decOut)) throw new Error(`Decompilation failed: ${(loadOut + decOut).trim().slice(0, 300)}`);
    edit.forEach((c, i) => { const x = o[first + i]; if (/rror|No symbol|More than one/i.test(x)) warnings.push(`“${c}”: ${x.trim().split('\n')[0]}`); });
    const text = o[o.length - 2];
    if (/Low-level ERROR|Cannot flush pretty printer/.test(text.slice(0, 4000)) || !/<\/function>/.test(text)) throw new Error(`Output interrupted by the engine: ${text.match(/(?:Low-level )?ERROR[^\n<]*/)?.[0] ?? 'incomplete output'}`);
    const res = this.#format(f, text, o[o.length - 1], st.strings, opts.rawNames, st.never);
    res.warnings.push(...warnings);
    if (opts.pcode) res.pcode = o[o.length - 1];
    return res;
  }
  /** Number of direct machine-code calls missing from the pseudo-code (excluding unreachable blocks). */
  #missing(f: Func, r: Decompiled): number {
    const an = this.an, p = this.prog, gone = new Set<number>(), seen = new Set<number>();
    for (const a of r.unreachable) { const b = f.blocks.find((x) => a >= x.start && a < x.end); if (b) gone.add(b.start); }
    let n = 0;
    for (const c of f.calls) {
      if (c.tail === false || seen.has(c.target) || r.refs.has(c.target)) continue;
      const b = f.blocks.find((x) => c.site >= x.start && c.site < x.end);
      if (b && gone.has(b.start)) continue;
      seen.add(c.target);
      const g = an.funcs.get(c.target), im = p.importAt.get(c.target) ?? (g?.thunk !== undefined ? p.importAt.get(g.thunk) : undefined);
      if (g?.thunk !== undefined && r.refs.has(g.thunk)) continue;
      const nm = im?.name ?? g?.name ?? '';
      if (nm && r.c.includes(shortName(nm))) continue;
      if (im && r.c.includes(im.name.replace(/\W/g, '_'))) continue;
      n++;
    }
    return n;
  }
  invalidate(addr?: number) { if (addr === undefined) this.#cache.clear(); else { this.#cache.delete(`${addr}`); this.#cache.delete(`${addr}r`); } }

  #format(f: Func, xml: string, raw: string, strings: { addr: number; text: string }[], rawNames = false, never = false): Decompiled {
    const p = this.prog;
    // Operation time → address
    const time = new Map<number, number>();
    for (const m of raw.matchAll(/^(?:0x|r0x)([0-9a-f]+):([0-9a-f]+):/gm)) time.set(parseInt(m[2], 16), p.toOff(BigInt('0x' + m[1])));
    const lines: DecLine[] = [{ text: '' }], refs = new Set<number>();
    const warnings: string[] = [];
    let cur = lines[0];
    let pendingType: string[] | null = null;
    const locals: { name: string; type: string }[] = [], params: { name: string; type: string }[] = [];
    let inProto = 0, protoTokens: string[] = [], retTokens: string[] = [], inRet = false, inDecl = false, decl: string[] = [], declVar = '';
    const re = /<(\/?)([a-z_]+)((?:\s+[a-z_]+="[^"]*")*)\s*(\/?)>([^<]*)/g;
    let m: RegExpExecArray | null;
    void pendingType;
    while ((m = re.exec(xml))) {
      const [, close, tag, at, self, body] = m;
      const attr = (k: string) => at.match(new RegExp(`\\b${k}="([^"]*)"`))?.[1];
      if (close) {
        if (tag === 'funcproto') inProto = 0;
        if (tag === 'return_type') inRet = false;
        if (tag === 'vardecl') { const name = declVar, type = cutTail(decl.join(''), ';').trim(); const t = name ? type.replace(new RegExp(`\\b${escapeRegExp(name)}\\b`), '').trim() : type; (inProto ? params : locals).push({ name, type: t }); inDecl = false; }
        if (body.trim()) cur.text += unescapeXml(body);
        continue;
      }
      if (tag === 'break') { lines.push((cur = { text: ' '.repeat(Number(attr('indent') ?? 0)) })); if (body.trim()) cur.text += unescapeXml(body); continue; }
      if (tag === 'funcproto') inProto = 1;
      if (tag === 'return_type') inRet = true;
      if (tag === 'vardecl') { inDecl = true; decl = []; declVar = ''; }
      let text = unescapeXml(body);
      const op = attr('opref');
      if (op !== undefined && cur.addr === undefined && (tag === 'statement' || tag === 'op' || tag === 'variable' || tag === 'funcname')) { const a = time.get(Number(op)); if (a !== undefined && a >= 0) cur.addr = a; }
      if (tag === 'variable' && text) { text = this.#fixVar(text, attr('color'), rawNames); if (inDecl && !declVar) declVar = text; }
      if (inRet) retTokens.push(text);
      if (inProto) protoTokens.push(text);
      if (inDecl) decl.push(text);
      cur.text += text;
      void self;
    }
    while (lines.length && !lines[0].text.trim()) lines.shift();
    while (lines.length && !lines[lines.length - 1].text.trim()) lines.pop();
    for (let i = lines.length - 1; i >= 0; i--) if (/^\s*setISAMode\(.*\);\s*$/.test(lines[i].text)) lines.splice(i, 1);
    for (const l of lines) {
      l.text = l.text.trimEnd().replace(/&@"/g, '@"').replace(/\bjoin\{([0-9a-fx,]+)\}/g, (_x, v: string) => 'join_' + v.replace(/0x0*/g, '').replace(/,/g, '_'));
      l.text = l.text.replace(/\bF([0-9a-f]{4,16})\b/g, (x, h) => { const a = p.toOff(BigInt('0x' + h)); refs.add(a); if (rawNames) return x; const g = this.an.funcs.get(a); return g ? shortName(g.name) : x; });
    }
    if (p.arch.lang.startsWith('RISCV')) for (const l of lines) if (l.text.includes('csreg')) l.text = l.text.replace(/\b[A-Za-z]*csreg([0-9a-f]{8,16})\b/g, (x, h) => riscvCsr(parseInt(h, 16) / 8) ?? riscvCsr(parseInt(h, 16)) ?? x);
    if (p.macho && !rawNames) objcSyntax(lines);
    if (!rawNames) this.#lowLiterals(f, lines, strings);
    this.#header(lines, never);
    // Decompiler warnings grouped
    const unreachable = lines.flatMap((l) => { const m = l.text.match(/WARNING: Removing unreachable block \(\w+,0x([0-9a-f]+)\)/); return m ? [p.toOff(BigInt('0x' + m[1]))] : []; });
    const dead = unreachable.length;
    for (let i = lines.length - 1; i >= 0; i--) if (/^\s*\/\* WARNING: Switch is manually overridden \*\/\s*$/.test(lines[i].text)) lines.splice(i, 1);
    if (dead) { const keep = lines.filter((l) => !/^\s*\/\* WARNING: Removing unreachable block/.test(l.text)); lines.length = 0; lines.push(...keep); warnings.push(`${plural(dead, 'unreachable block')} removed`); }
    while (lines.length && !lines[0].text.trim()) lines.shift();
    const c = lines.map((l) => l.text).join('\n');
    for (const w of c.matchAll(/\/\* (WARNING:[\s\S]*?)\*\//g)) warnings.push(w[1].replace(/\s+/g, ' ').trim());
    const sig = protoTokens.join('').replace(/\s+/g, ' ').trim() || `${shortName(f.name)}()`;
    const seen = new Set<number>(), callees: { addr: number; name: string }[] = [];
    for (const x of f.calls) if (!seen.has(x.target)) { seen.add(x.target); callees.push({ addr: x.target, name: this.an.nameOf(x.target) }); }
    return { addr: f.addr, name: this.an.display(f), signature: sig, c, lines, callees, strings, locals, params, returnType: retTokens.join('').trim(), warnings: [...new Set(warnings)], ms: 0, unreachable, refs };
  }
  /**
   * Image loaded at 0 (library, PIE, position-independent i386 code): the engine leaves an address
   * below 0x10000 as a number. Such a constant becomes the string or the name only if the function really references
   * this address (start of a string or function) and if it is used as an argument or an assigned value.
   */
  #lowLiterals(f: Func, lines: DecLine[], strings: { addr: number; text: string }[]) {
    const p = this.prog, lit = new Map<number, string>();
    for (const s of strings) {
      if (s.addr < 0x100 || p.va(s.addr) > 0xffffn || lit.has(s.addr)) continue;
      const st = stringAt(p, s.addr, 1);
      if (st) lit.set(s.addr, (st.enc === 'utf16le' ? (p.types.abi.wchar === 2 ? 'L' : 'u') : st.enc === 'utf32le' ? (p.types.abi.wchar === 4 ? 'L' : 'U') : '') + JSON.stringify(st.text.length > 120 ? st.text.slice(0, 117) + '…' : st.text));
    }
    for (const b of f.blocks) for (const x of this.an.xrefs.fromRange(b.start, b.end)) {
      if (x.kind !== XK.ADDR || x.to < 0x100 || p.va(x.to) > 0xffffn || lit.has(x.to)) continue;
      const g = this.an.funcs.get(x.to);
      if (g && !g.isImport) lit.set(x.to, shortName(g.name));
    }
    if (!lit.size) return;
    const RE = /((?:[(,]|[^=!<>]=)\s*)(\((?:char|wchar_t|char16_t|char32_t|uchar|byte|undefined|void|code)\s*\*\)\s*)?0x([0-9a-f]{3,4})\b(?=\s*[,);])/g;
    for (const l of lines) {
      if (!l.text.includes('0x') || /^\s*(\/\/|\/\*)/.test(l.text)) continue;
      l.text = l.text.replace(RE, (m0, pre: string, _cast: string | undefined, h: string) => { const r = lit.get(p.toOff(BigInt('0x' + h))); return r === undefined ? m0 : pre + r; });
    }
  }
  /** Function header on one line (or cut at the parameters), reproducibly. */
  #header(lines: DecLine[], never: boolean) {
    const b = lines.findIndex((l) => l.text === '{');
    if (b < 1) return;
    let a = b;
    while (a > 0 && !/^\s*\/\*|\*\/\s*$|^\s*\/\//.test(lines[a - 1].text)) a--;
    let t = lines.slice(a, b).map((l) => l.text).join(' ').replace(/\s+/g, ' ').trim();
    if (!/\)$/.test(t)) return;
    if (/\snoreturn\s*\(/.test(t)) { t = t.replace(/(?<!\s)\s+noreturn\s*\(/, '('); never = true; }
    if (never) t = `noreturn ${t}`;
    t = t.replace(/\(\s+/g, '(').replace(/(?<!\s)\s+\(/, '(').replace(/,(?=\S)/g, ', ');
    const out: DecLine[] = [], addr = lines.slice(a, b).find((l) => l.addr !== undefined)?.addr, at = t.indexOf('(');
    if (t.length <= 110) out.push({ text: t, addr });
    else { const pad = ' '.repeat(Math.min(24, at + 1)); let cur = ''; for (const p of t.split(/(?<=,) /)) { if (cur && cur.length + p.length > 108) { out.push({ text: cur, addr }); cur = pad + p; } else cur = cur ? `${cur} ${p}` : p; } out.push({ text: cur, addr }); }
    lines.splice(a, b - a, ...out, { text: '' });
  }
  /** External symbol cited by its address: it becomes an imported function of the analysis. */
  #externName(a: number): string { const base = a - ((a - this.prog.seg(a)!.start) % 16); if (!this.an.funcs.has(base)) this.an.define(base); return fnAlias(this.prog.va(base)); }
  #fixVar(t: string, color?: string, raw = false): string {
    const p = this.prog;
    const g = t.match(/^([a-z]{1,3})?(?:Ram|RAM|ram|CODE|Code|code|mem)([0-9a-f]{4,16})$/);
    if (g && raw) { const a = p.toOff(BigInt('0x' + g[2])); if (p.seg(a)?.name === '.extern') return this.#externName(a); return p.displayName(a) ? shortName(p.symsAt.get(a)!.name).replace(NONWORD, '_') : `g_${BigInt('0x' + g[2]).toString(16)}`; }
    if (g) { const a = p.toOff(BigInt('0x' + g[2])); return p.displayName(a) ? shortName(p.symsAt.get(a)!.name) : `g_${BigInt('0x' + g[2]).toString(16)}`; }
    if (raw && /^0x[0-9a-f]{5,16}$/.test(t)) { const a = p.toOff(BigInt(t)); if (p.seg(a)?.name === '.extern') return this.#externName(a); }
    if (raw) { const m = t.match(/^0x([0-9a-f]{5,16})$/); if (m && this.extra) { const a = p.toOff(BigInt(t)); if (a > 0xffff && p.mapped(a)) { const ex = this.extra(a, XK.ADDR); if (ex) return ex.name; if (this.an.funcs.has(a)) return fnAlias(p.va(a)); } } return t; }
    if (color === '0x5' || /^0x[0-9a-f]+$/.test(t)) {
      if (/^0x[0-9a-f]{5,16}$/.test(t)) {
        const a = p.toOff(BigInt(t));
        if (a > 0xffff && p.mapped(a)) {
          const cf = p.cfstr.get(a);
          if (cf !== undefined) return `@${JSON.stringify(cf.length > 120 ? cf.slice(0, 117) + "…" : cf)}`;
          const fn = this.an.funcs.get(a);
          if (fn) return raw ? fnAlias(p.va(a)) : shortName(fn.name);
          const s = stringAt(p, a, 3);
          if (s) return (s.enc === 'utf16le' ? (p.types.abi.wchar === 2 ? 'L' : 'u') : s.enc === 'utf32le' ? (p.types.abi.wchar === 4 ? 'L' : 'U') : '') + JSON.stringify(s.text.length > 120 ? s.text.slice(0, 117) + '…' : s.text);
          const sym = p.symsAt.get(a);
          if (sym && sym.kind !== 'func') return `&${raw ? shortName(sym.name).replace(NONWORD, '_') : shortName(sym.name)}`;
        }
      }
    }
    return t;
  }
  close() { this.engine.close(); }
}
/** Rewrites Objective-C message sends: objc_msgSend$a:b:(o, s, x, y) → [o a:x b:y]. */
function objcSyntax(lines: DecLine[]) {
  const RE = /objc_msgSend(?:\$([\w:$]+))?\(/g;
  const depth = (t: string) => { let d = 0, q = ''; for (let i = 0; i < t.length; i++) { const c = t[i]; if (q) { if (c === '\\') i++; else if (c === q) q = ''; } else if (c === '"' || c === "'") q = c; else if (c === '(') d++; else if (c === ')') d--; } return d; };
  for (let i = 0; i < lines.length; i++) {
    if (!/objc_msgSend[$(]/.test(lines[i].text)) continue;
    while (i + 1 < lines.length && depth(lines[i].text) > 0 && lines[i].text.length < 4000) { lines[i].text = `${lines[i].text.trimEnd()} ${lines[i + 1].text.trim()}`; lines.splice(i + 1, 1); }
    let t = lines[i].text;
    for (let guard = 0, from = t.length; guard < 60; guard++) {
      // Rightmost first: nested calls are rewritten from the inside
      let at = -1, sel = '', open = 0;
      RE.lastIndex = 0;
      for (let m; (m = RE.exec(t)) && m.index < from;) { at = m.index; sel = m[1] ?? ''; open = m.index + m[0].length; }
      if (at < 0) break;
      from = at;
      const args: string[] = [];
      let d = 0, q = '', st = open, end = -1;
      for (let k = open; k < t.length; k++) { const c = t[k]; if (q) { if (c === '\\') k++; else if (c === q) q = ''; continue; } if (c === '"' || c === "'") q = c; else if (c === '(' || c === '[' || c === '{') d++; else if (c === ')' && d === 0) { if (t.slice(st, k).trim()) args.push(t.slice(st, k).trim()); end = k; break; } else if (c === ')' || c === ']' || c === '}') d--; else if (c === ',' && d === 0) { args.push(t.slice(st, k).trim()); st = k + 1; } }
      if (end < 0) continue;
      if (!sel) { const m = args[1]?.match(/^(?:\([^)]*\))?\*?&?(?:sel_([\w:$]+)|"([\w:$]+)")$/); if (!m) continue; sel = m[1] ?? m[2]; }
      const parts = sel.split(':'), n = parts.length - 1, rest = args.slice(2);
      if (!args.length || rest.length < n) continue;
      const recv = /^\(/.test(args[0]) && !/^\([^()]*\)$/.test(args[0]) ? `(${args[0]})` : args[0], msg = n ? parts.slice(0, n).map((x, k) => `${x}:${rest[k]}`).join(' ') : sel;
      t = `${t.slice(0, at)}[${recv} ${msg}]${t.slice(end + 1)}`;
    }
    lines[i].text = t;
  }
}
const strName = (t: string) => 's_' + (t.replace(/[^\w]+/g, '_').slice(0, 24) || 'string');
function share(d: Uint8Array): Uint8Array {
  if (d.buffer instanceof SharedArrayBuffer) return d;
  const s = new Uint8Array(new SharedArrayBuffer(d.length));
  s.set(d);
  return s;
}
