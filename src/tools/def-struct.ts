// Reconstruction of a C structure from the accesses to a pointer (a function parameter) in the pseudo-C:
// offsets, sizes, types, reads and writes, arrays, tracking into called functions.
import { t, InputError, NotNative } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import type { Decompiled } from '../native/decompile.ts';
import { TARGET } from './def-session.ts';
import { plural } from '../util/cut.ts';

/**
 * Calls in decompiled code, as matchAll(/\b([A-Za-z_][\w:~]*)\s*\(/g) finds them, in linear time: in a run of [\w:~]
 * the name starts at the first letter or "_" on a word boundary and spans the rest of the run, so that all the starts
 * of a run share one outcome. `open` is the position of the parenthesis.
 */
export function* callSites(code: string): Generator<{ name: string; index: number; open: number }> {
  const RUN = /[\w:~]+/g, PAREN = /\s*\(/y;
  for (let m: RegExpExecArray | null; (m = RUN.exec(code)); ) {
    const e = m.index + m[0].length;
    let p = m.index;
    while (p < e && !(/[A-Za-z_]/.test(code[p]) && (p === 0 || !/\w/.test(code[p - 1])))) p++;
    if (p >= e) continue;
    PAREN.lastIndex = e;
    const q = PAREN.exec(code);
    if (q) yield { name: code.slice(p, e), index: p, open: e + q[0].length - 1 };
  }
}

interface Access { off: number; size: number; type: string; write: boolean; array: boolean; func: string; vtable?: boolean }
/** Size of a decompiler (Ghidra) type; 0 if unknown. */
function sizeOf(ty: string, ptr: number, longSize: number): number {
  const s = ty.replace(/\s+/g, ' ').trim();
  if (/\*$/.test(s)) return ptr;
  const m: Record<string, number> = { undefined: 1, undefined1: 1, char: 1, uchar: 1, byte: 1, bool: 1, sbyte: 1, int1: 1, uint1: 1, undefined2: 2, short: 2, ushort: 2, word: 2, wchar16: 2, wchar_t: 2, int2: 2, uint2: 2, undefined4: 4, int: 4, uint: 4, float: 4, dword: 4, int4: 4, uint4: 4, wchar32: 4, undefined8: 8, longlong: 8, ulonglong: 8, double: 8, qword: 8, int8: 8, uint8: 8, undefined16: 16, float10: 10 };
  if (s === 'long' || s === 'ulong') return longSize;
  return m[s] ?? 0;
}
/** Portable C type for a field. */
function cType(ty: string, size: number): string {
  const s = ty.replace(/\s+/g, ' ').trim();
  if (/\*$/.test(s)) return /^(?:char|wchar_t|wchar16) \*$/.test(s) ? s : 'void *';
  const named: Record<string, string> = { char: 'char', bool: 'bool', float: 'float', double: 'double', short: 'int16_t', ushort: 'uint16_t', int: 'int32_t', uint: 'uint32_t', longlong: 'int64_t', ulonglong: 'uint64_t', wchar_t: 'wchar_t', wchar16: 'wchar_t' };
  return named[s] ?? ({ 1: 'uint8_t', 2: 'uint16_t', 4: 'uint32_t', 8: 'uint64_t' } as Record<number, string>)[size] ?? `uint8_t`;
}
/** Expression in balanced parentheses starting at `i` (on the opening parenthesis). */
function balanced(s: string, i: number): number {
  let d = 0;
  for (let k = i; k < s.length; k++) { if (s[k] === '(') d++; else if (s[k] === ')' && --d === 0) return k; }
  return -1;
}
/** Top-level terms of a sum (“a + 0x10 - b * 4”). */
function terms(e: string): { sign: number; text: string }[] {
  const out: { sign: number; text: string }[] = [];
  let d = 0, cur = '', sign = 1;
  for (let i = 0; i < e.length; i++) {
    const ch = e[i];
    if (ch === '(') d++; else if (ch === ')') d--;
    if (d === 0 && (ch === '+' || ch === '-') && cur.trim() && !/[*/]\s*$/.test(cur)) { out.push({ sign, text: cur.trim() }); sign = ch === '-' ? -1 : 1; cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push({ sign, text: cur.trim() });
  return out;
}
/** Integer constant (decimal, hexadecimal, negative; a 64-bit hexadecimal beyond 2^63 is negative). */
function num(s: string): number | null {
  const m = /^(-?)\s*(0x[0-9a-f]+|\d+)$/i.exec(s.trim());
  if (!m) return null;
  let v = BigInt(m[2]);
  if (v >= 1n << 63n) v -= 1n << 64n;
  const n = Number(v);
  return m[1] ? -n : n;
}
const castRe = /^\(\s*([A-Za-z_][\w ]*?)\s*(\**)\s*\)\s*/;
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Accesses to the pointer `v` in a pseudo-C. `shift` offsets (sub-structure passed to a called function). */
function scan(code: string, v: string, decl: string, shift: number, func: string, ptr: number, longSize: number): { acc: Access[]; calls: { name: string; arg: number; shift: number }[] } {
  const acc: Access[] = [], calls: { name: string; arg: number; shift: number }[] = [];
  const declStar = /\*\s*$/.test(decl.trim()), elem = declStar ? decl.trim().replace(/(?<!\s)\s*\*$/, '') : '', elemSize = declStar ? sizeOf(elem, ptr, longSize) || 1 : 1;
  const vre = new RegExp(`^${esc(v)}$`);
  /** Offset in bytes of an address expression based on v, or null. */
  // A cast to an integer counts in bytes; to a typed pointer, at the element's scale; without a cast, at
  // the scale of the parameter's declared type (C pointer arithmetic).
  const deref = new RegExp(`^\\*\\s*(?:\\(\\s*[A-Za-z_][\\w ]*\\**\\s*\\)\\s*)?${esc(v)}$`);
  const offsetOf = (e: string): { off: number; array: boolean; vt: boolean } | null => {
    let found = false, scale = 1, off = 0, array = false, vt = false;
    for (const tm of terms(e)) {
      let x = tm.text, sc = declStar ? elemSize : 1;
      const c = castRe.exec(x);
      if (c && c[0].length < x.length) { x = x.slice(c[0].length).trim(); sc = !c[2] ? 1 : c[2].length > 1 ? ptr : sizeOf(c[1], ptr, longSize) || 1; }
      if (vre.test(x)) { if (found || tm.sign < 0) return null; found = true; scale = sc; continue; }
      if (deref.test(x)) { if (found) return null; found = true; vt = true; continue; }
      const n = num(x);
      if (n !== null) { off += tm.sign * n; continue; }
      if (/\*\s*(?:0x[0-9a-f]+|\d+)$|^(?:0x[0-9a-f]+|\d+)\s*\*/i.test(x)) { array = true; continue; }
      return null;
    }
    return found ? { off: off * scale, array, vt } : null;
  };
  // 1. *(TYPE *)(expr) and *(TYPE *)v
  for (let i = code.indexOf('*('); i >= 0; i = code.indexOf('*(', i + 2)) {
    const m = /^\*\(\s*([A-Za-z_][\w ]*?)\s*(\*+)\s*\)/.exec(code.slice(i, i + 120));
    if (!m) continue;
    const ty = `${m[1]} ${m[2].slice(1)}`.trim(), j = i + m[0].length;
    let expr: string, end: number;
    if (code[j] === '(') { end = balanced(code, j); if (end < 0) continue; expr = code.slice(j + 1, end); end++; }
    else { const w = /^[A-Za-z_]\w*/.exec(code.slice(j)); if (!w) continue; expr = w[0]; end = j + w[0].length; }
    const o = offsetOf(expr);
    if (!o) continue;
    const size = sizeOf(ty, ptr, longSize) || 1, write = /^\s*(?:=[^=]|\+=|-=|\|=|&=|\^=|\+\+|--)/.test(code.slice(end, end + 4));
    if (o.vt) { acc.push({ off: shift, size: ptr, type: 'void *', write: false, array: false, func, vtable: true }); continue; }
    acc.push({ off: shift + o.off, size, type: ty, write, array: o.array, func });
  }
  // 2. v[N] and *v (typed pointer)
  if (declStar) {
    for (const m of code.matchAll(new RegExp(`(?<![\\w.>])${esc(v)}\\[(0x[0-9a-f]+|\\d+)\\]`, 'gi'))) { const n = num(m[1])!, rest = code.slice(m.index! + m[0].length, m.index! + m[0].length + 4); acc.push({ off: shift + n * elemSize, size: elemSize, type: elem, write: /^\s*(?:=[^=]|\+=|-=|\|=|&=)/.test(rest), array: false, func }); }
    for (const m of code.matchAll(new RegExp(`(?<![\\w)\\]])\\*${esc(v)}\\b(?!\\s*\\[)`, 'g'))) { const rest = code.slice(m.index! + m[0].length, m.index! + m[0].length + 4); acc.push({ off: shift, size: elemSize, type: elem, write: /^\s*(?:=[^=]|\+=|-=|\|=|&=)/.test(rest), array: false, func }); }
  }
  // 3. calls that receive v or v + n
  for (const m of callSites(code)) {
    const name = m.name;
    if (/^(?:if|while|for|switch|return|sizeof|CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+)$/.test(name)) continue;
    const open = m.open, close = balanced(code, open);
    if (close < 0) continue;
    const inner = code.slice(open + 1, close), args: string[] = [];
    let d = 0, cur = '';
    for (const ch of inner) { if (ch === '(') d++; else if (ch === ')') d--; if (ch === ',' && d === 0) { args.push(cur.trim()); cur = ''; continue; } cur += ch; }
    if (cur.trim()) args.push(cur.trim());
    args.forEach((a, k) => { let x = a; const c = castRe.exec(x); if (c) x = x.slice(c[0].length).trim(); if (vre.test(x)) { calls.push({ name, arg: k, shift }); return; } const o = /^\(?(.*?)\)?$/.exec(x) ? offsetOf(x.replace(/^\((.*)\)$/, '$1')) : null; if (o && !o.vt && !o.array && o.off > 0) calls.push({ name, arg: k, shift: shift + o.off }); });
  }
  return { acc, calls };
}

async function decompile(x: Target, addr: number, c: Ctx): Promise<Decompiled | null> {
  try { return await x.decompiler.decompile(addr, { signal: c.signal, timeoutMs: 90_000 }); } catch { return null; }
}

export const structTools: Tool[] = [
  {
    name: 'infer_struct', group: 'types', title: 'Reconstruct a structure',
    desc: 'Reconstructs the C structure pointed to by a function parameter from its accesses in the pseudo-C (offsets, sizes, types, reads/writes, arrays, virtual table), following the called functions that receive this pointer or a sub-structure. apply=true defines the type and applies it to the parameter: the pseudo-C then shows param->field. All processors.',
    input: { target: TARGET, func: t.req('function'), param: t.str('parameter: number (1 = first) or name (param_1)', { def: '1' }), depth: t.int('tracking depth into the called functions', { def: 2, min: 0, max: 4 }), name: t.str('name of the structure (default: s_<function>_<parameter>)'), apply: t.bool('define the structure and type the parameter', { def: false }) },
    slow: true,
    run: async (a, c) => {
      const x = c.target();
      if (!x.isNative) throw new NotNative('infer_struct applies to native code (the decompiler\'s pseudo-C).');
      const p = x.program, an = x.analysis, f = x.func(a.func), ptr = p.arch.bits / 8, longSize = p.pe ? 4 : p.arch.bits === 64 ? 8 : 4;
      const top = await decompile(x, f.addr, c);
      if (!top) throw new InputError(`Could not decompile ${an.display(f)}.`);
      const pi = /^\d+$/.test(String(a.param)) ? Number(a.param) - 1 : top.params.findIndex((q) => q.name === a.param);
      const param = top.params[pi];
      if (!param) throw new InputError(`Parameter “${a.param}” not found: ${top.params.map((q, i) => `${i + 1} = ${q.type} ${q.name}`).join(', ') || 'the function has no parameter'}.`);
      const all: Access[] = [], seen = new Set<string>(), visited: string[] = [];
      const walk = async (d: Decompiled, v: string, decl: string, shift: number, depth: number) => {
        const key = `${d.addr}:${v}:${shift}`;
        if (seen.has(key) || seen.size > 40) return;
        seen.add(key);
        visited.push(`${d.name}${shift ? ` (+0x${shift.toString(16)})` : ''}`);
        const r = scan(d.c, v, decl, shift, d.name, ptr, longSize);
        all.push(...r.acc);
        if (depth <= 0) return;
        for (const call of r.calls) {
          const callee = d.callees.find((q) => q.name === call.name);
          if (!callee || an.funcs.get(callee.addr)?.isImport) continue;
          const sub = await decompile(x, callee.addr, c);
          const q = sub?.params[call.arg];
          if (sub && q) await walk(sub, q.name, q.type, call.shift, depth - 1);
        }
      };
      await walk(top, param.name, param.type, 0, a.depth);
      if (!all.length) return { data: { function: an.display(f), parameter: `${param.type} ${param.name}`, result: 'no offset access to this pointer in the pseudo-C', functions_read: visited }, next: ['decompile'] };
      // One field per offset: the most frequent type (on a tie, the largest).
      const by = new Map<number, Access[]>(), notes: string[] = [];
      const neg = all.filter((q) => q.off < 0).length, far = all.filter((q) => q.off > 1 << 20).length;
      if (neg) notes.push(`${plural(neg, 'access', 'accesses')} at a negative offset (the pointer probably targets the middle of an enclosing structure): not placed`);
      if (far) notes.push(`${plural(far, 'access', 'accesses')} beyond 1 MiB: not placed`);
      if (seen.size > 40) notes.push('40 functions followed at most: a smaller depth to go faster, or func= on a called function');
      for (const q of all) { if (q.off < 0 || q.off > 1 << 20) continue; const l = by.get(q.off) ?? []; l.push(q); by.set(q.off, l); }
      const fields: { off: number; size: number; type: string; reads: number; writes: number; array: boolean; vtable: boolean; funcs: string[]; alt: string[] }[] = [];
      for (const [off, l] of [...by].sort((m, n) => m[0] - n[0])) {
        const votes = new Map<string, { n: number; size: number }>();
        for (const q of l) { const k = cType(q.type, q.size); const v = votes.get(k) ?? { n: 0, size: q.size }; v.n++; votes.set(k, v); }
        const [best, bv] = [...votes].sort((m, n) => n[1].n - m[1].n || n[1].size - m[1].size)[0];
        fields.push({ off, size: bv.size, type: l.some((q) => q.vtable) ? 'void *' : best, reads: l.filter((q) => !q.write).length, writes: l.filter((q) => q.write).length, array: l.some((q) => q.array), vtable: l.some((q) => q.vtable), funcs: [...new Set(l.map((q) => q.func))], alt: [...votes.keys()].filter((k) => k !== best) });
      }
      // Overlaps: keep the first field, report the other one.
      const kept: typeof fields = [], overlaps: string[] = [];
      for (const q of fields) { const prev = kept[kept.length - 1]; if (prev && q.off < prev.off + prev.size) { overlaps.push(`0x${q.off.toString(16)} (${q.type}) overlaps 0x${prev.off.toString(16)} (${prev.type})`); continue; } kept.push(q); }
      const fname = an.display(f).replace(/[^\w]/g, '_').replace(/^(\d)/, '_$1'), sname = (a.name || `s_${fname}_${param.name}`).replace(/[^\w]/g, '_');
      const lines: string[] = [];
      let pos = 0;
      for (const q of kept) {
        if (q.off > pos) lines.push(`    uint8_t pad_0x${pos.toString(16)}[0x${(q.off - pos).toString(16)}];`);
        const name = q.vtable ? 'vtable' : `field_0x${q.off.toString(16)}`;
        const note = [q.array ? 'indexed (array?)' : '', q.alt.length ? `also read as ${q.alt.join(', ')}` : '', `${plural(q.reads, 'read')}, ${plural(q.writes, 'write')}`].filter(Boolean).join('; ');
        const decl = q.type.endsWith('*') ? q.type + name : `${q.type} ${name}`;
        lines.push(`    ${decl};${' '.repeat(Math.max(1, 36 - decl.length))}// +0x${q.off.toString(16)} ${note}`);
        pos = q.off + q.size;
      }
      const def = `struct ${sname} {\n${lines.join('\n')}\n};`;
      const out: any = { function: an.display(f), parameter: `${param.type} ${param.name}`, seen_size: `0x${pos.toString(16)} bytes at least`, fields: kept.map((q) => ({ offset: '0x' + q.off.toString(16), size: q.size, type: q.type, reads: q.reads, writes: q.writes, ...(q.array ? { array: true } : {}), ...(q.vtable ? { vtable: true } : {}), functions: q.funcs.slice(0, 4).join(', ') })), ...(overlaps.length ? { overlays: overlaps } : {}), functions_read: visited, definition: def };
      if (a.apply) {
        const db = p.types;
        try { db.parse(def); } catch (e: any) { throw new InputError(`Definition refused by the type parser: ${e.message}`); }
        c.session.db.setNote(x.sha256, 'type', 0, sname, def);
        const params = top.params.map((q, i) => (i === pi ? `struct ${sname} *${q.name}` : `${q.type} ${q.name}`.replace(/(?<!\s)\s+\*/g, ' *')));
        const proto = `${top.returnType} ${top.name}(${params.join(', ')})`;
        try { db.parseProto(proto); } catch (e: any) { throw new InputError(`Prototype refused: ${proto} (${e.message})`); }
        c.session.db.setNote(x.sha256, 'proto', f.addr, '', proto);
        x.invalidate();
        out.applied = { type: `struct ${sname}`, prototype: proto };
      }
      return { data: out, limits: notes, next: a.apply ? ['decompile'] : ['infer_struct apply=true', 'types'] };
    },
  },
];
