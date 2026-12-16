// Navigation and tracking: context of an address, details of an instruction, call sites, path of a feature,
// data flow, imported execution coverage, progress, evidence import.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { t, InputError, NotNative } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { type Func, XK } from '../native/analyze.ts';
import { shortName } from '../native/decompile.ts';
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { stringAt } from '../native/strings.ts';
import { disassemble, pcode } from '../native/disasm.ts';
import { cutList, cutText, plural } from '../util/cut.ts';

/** Question states written by Revelix 2.x (exports made before 3.0), read as today's states. */
export const LEGACY_STATE: Record<string, string> = { ouverte: 'open', 'résolue': 'resolved', 'abandonnée': 'abandoned' };

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
/** Everything known about an address. */
function context(x: Target, at: number): any {
  const p = x.program, an = x.analysis, s = p.seg(at), f = an.containing(at), sym = p.symsAt.get(at), imp = p.importAt.get(at), st = stringAt(p, at, 3), tgt = p.ptrs.get(at);
  const off = s && s.fileOff >= 0 && at - s.start < s.data.length ? s.fileOff + at - s.start : undefined;
  const near = f ? undefined : an.list.filter((g) => g.addr < at).pop();
  return {
    address: p.fmt(at), rva: at >= p.imageBase ? '0x' + (at - p.imageBase).toString(16) : undefined, file: off !== undefined ? '0x' + off.toString(16) : 'not present in the file', segment: s ? `${s.name} (${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'})` : 'outside memory',
    kind: imp ? `import ${imp.lib ? imp.lib + '!' : ''}${imp.name}` : f ? (f.addr === at ? 'function start' : 'code') : st ? 'string' : s?.x ? 'executable area outside any function' : 'data',
    function: f ? `${an.display(f)} + 0x${(at - f.addr).toString(16)}` : undefined, previous_function: !f && near && s?.x ? `${an.display(near)} + 0x${(at - near.addr).toString(16)}` : undefined, name: sym?.name, string: cutText(st?.text, 200), points_to: tgt !== undefined ? `${p.fmt(tgt)} ${p.displayName(tgt) ?? ''}`.trim() : undefined,
    instruction: f ? disassemble(p, an, at, { count: 1, thumb: an.isThumb(f.addr) })[0]?.text : undefined, references: an.xrefs.toRange(at).length,
    annotations: x.session.db.notes(x.sha256, undefined, at).map((n) => `${n.kind}${n.key ? ' ' + n.key : ''}: ${n.value}`),
  };
}
/** Next or previous analyzed object: function, symbol or string. */
function hop(x: Target, at: number, n: number): number {
  if (!n) return at;
  const l: number[] = x.slot('objects', () => [...new Set([...x.analysis.list.map((f) => f.addr), ...x.program.symsAt.keys(), ...x.strings.list.map((s) => s.addr)])].sort((p, q) => p - q));
  let i = l.findIndex((v) => (n > 0 ? v > at : v >= at));
  i = n > 0 ? (i < 0 ? l.length : i) + n - 1 : (i < 0 ? l.length : i) + n;
  if (i < 0 || i >= l.length) throw new InputError(`No analyzed object ${n > 0 ? 'after' : 'before'} this address.`);
  return l[i];
}
let iced: any;
const loadIced = () => (iced ??= createRequire(import.meta.url)('iced-x86'));
function instruction(x: Target, at: number): any {
  const p = x.program, an = x.analysis, cpu = p.arch.cpu, f = an.containing(at), line = disassemble(p, an, at, { count: 1, thumb: an.isThumb(f?.addr ?? at) })[0];
  if (!line) throw new InputError(`No readable instruction at ${p.fmt(at)}.`);
  const out: any = { address: p.fmt(at), bytes: Buffer.from(line.bytes).toString('hex'), text: line.text, note: line.note || undefined };
  if (cpu === 'x64' || cpu === 'x86' || cpu === 'x16') {
    const I = loadIced(), d = new I.Decoder(cpu === 'x64' ? 64 : cpu === 'x86' ? 32 : 16, p.read(at, 15)!, I.DecoderOptions.None);
    d.ip = p.va(at);
    const i = d.decode(), fac = new I.InstructionInfoFactory(), info = fac.info(i), acc = (a: number) => ({ [I.OpAccess.Read]: 'read', [I.OpAccess.Write]: 'written', [I.OpAccess.ReadWrite]: 'read and written', [I.OpAccess.CondRead]: 'read conditionally', [I.OpAccess.CondWrite]: 'written conditionally', [I.OpAccess.ReadCondWrite]: 'read, written conditionally' } as any)[a] ?? '';
    const flags = (v: number) => Object.entries(I.RflagsBits).filter(([k, b]) => typeof b === 'number' && b && v & (b as number) && isNaN(Number(k))).map(([k]) => k);
    Object.assign(out, {
      mnemonic: I.Mnemonic[i.mnemonic], encoding: I.EncodingKind[i.encoding], cpuid_features: [...i.cpuidFeatures()].map((c: number) => I.CpuidFeature[c]), flow: I.FlowControl[i.flowControl], privileged: i.isPrivileged,
      registers: info.usedRegisters().map((r: any) => `${I.Register[r.register]} ${acc(r.access)}`), memory: info.usedMemory().map((m: any) => `${I.MemorySize[m.memorySize]} ${acc(m.access)}`),
      flags_read: flags(i.rflagsRead), flags_written: flags(i.rflagsModified), stack: i.stackPointerIncrement || undefined, target: i.nearBranchTarget ? '0x' + i.nearBranchTarget.toString(16) : undefined,
    });
    i.free(); d.free(); fac.free();
  } else {
    const s = Sleigh.get(p.arch.lang), ctx = s.context({ ...p.context, ...(an.isThumb(f?.addr ?? at) ? { TMode: 1 } : {}) }), l = s.lift(p.va(at), (a, n) => { const o = p.toOff(a); return o < 0 ? null : p.read(o, n); }, an.contexts?.get(at, ctx) ?? ctx), rd = new Set<string>(), wr = new Set<string>();
    for (const o of l.ops) { for (const v of o.in) { const n = s.regName(v); if (n) rd.add(n); } if (o.out) { const n = s.regName(o.out); if (n) wr.add(n); } }
    Object.assign(out, { registers_read: [...rd], registers_written: [...wr], memory: { reads: l.ops.filter((o) => o.op === OP.LOAD).length, writes: l.ops.filter((o) => o.op === OP.STORE).length }, delay_slot: l.delay || undefined });
  }
  out.pcode = pcode(p, at, { count: 1, thumb: an.isThumb(f?.addr ?? at), an }).split('\n').slice(1).map((s) => s.trim());
  return out;
}

/** Variables and their definitions, line by line, in the pseudo-C. */
/**
 * The addresses of a trace text, as matchAll(/(?:[\w.-]+[+!])?(0x[0-9a-f]+|\b[0-9a-f]{6,16}\b)/gi) finds them (group
 * 1), in linear time: from any position of a run of [\w.-] the run ends at the same place, so whether a module name
 * ("name+" or "name!") comes before an address is decided once per run.
 */
export function* traceAddresses(s: string): Generator<string> {
  const ADDR = /0x[0-9a-f]+|\b[0-9a-f]{6,16}\b/iy, RUN = /[\w.-]*/y;
  let runEnd = -1, named: RegExpExecArray | null = null;
  for (let p = 0; p < s.length; ) {
    if (p >= runEnd) {
      RUN.lastIndex = p;
      runEnd = p + RUN.exec(s)![0].length;
      named = null;
      if (runEnd > p && (s[runEnd] === '+' || s[runEnd] === '!')) { ADDR.lastIndex = runEnd + 1; named = ADDR.exec(s); }
    }
    if (runEnd > p && named) { yield named[0]; p = named.index + named[0].length; continue; }
    ADDR.lastIndex = p;
    const a = ADDR.exec(s);
    if (a) { yield a[0]; p += a[0].length; continue; }
    p++;
  }
}

function dataflow(lines: string[], vars: Set<string>, start: string, forward: boolean): { line: number; text: string; why: string }[] {
  const ID = /[A-Za-z_]\w*/g, info = lines.map((s) => {
    const code = s.replace(/"(?:\\.|[^"\\])*"/g, '""').replace(/\/\*.*?\*\//g, ''), def = new Set<string>(), use = new Set<string>();
    const m = code.match(/^\s*(?!\s)(\*+\s*(?!\s))?\(?\*?\s*([A-Za-z_]\w*)((?:\s*\[[^\]]*\]|->\w+|\.\w+)*)\)?\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)/);
    let rest = code;
    if (m && vars.has(m[2])) { def.add(m[2]); if (m[1] || m[3] || !/[^-+*/%&|^<>]=(?!=)/.test(m[0])) use.add(m[2]); rest = code.slice(m[0].length) + ' ' + (m[3] ?? ''); }
    for (const q of code.matchAll(/(?:\+\+|--)\s*([A-Za-z_]\w*)|(?<!\w)\d*([A-Za-z_]\w*)\s*(?:\+\+|--)/g)) { const v = q[1] ?? q[2]; if (vars.has(v)) { def.add(v); use.add(v); } }
    for (const q of code.matchAll(/&([A-Za-z_]\w*)/g)) if (vars.has(q[1]) && /\w\(/.test(code)) def.add(q[1]);
    for (const q of rest.matchAll(ID)) if (vars.has(q[0])) use.add(q[0]);
    return { def, use, decl: /^\s*[A-Za-z_][\w *]*\s\**[A-Za-z_]\w*(?:\s*\[[^\]]*\])?;\s*$/.test(code) };
  });
  const hot = new Set([start]), hit = new Map<number, string>();
  for (let pass = 0, n = -1; pass < 60 && n !== hot.size + hit.size; pass++) {
    n = hot.size + hit.size;
    info.forEach((q, i) => {
      if (q.decl) return;
      if (forward) { const u = [...q.use].find((v) => hot.has(v)); if (u) { hit.set(i, `uses ${u}`); for (const v of q.def) hot.add(v); } else if ([...q.def].some((v) => v === start)) hit.set(i, `defines ${start}`); }
      else { const d = [...q.def].find((v) => hot.has(v)); if (d) { hit.set(i, `defines ${d}`); for (const v of q.use) hot.add(v); } }
    });
  }
  return [...hit].sort((a, b) => a[0] - b[0]).map(([line, why]) => ({ line: line + 1, text: lines[line].trim(), why }));
}
/** DynamoRIO / Frida coverage (drcov), or a plain list of addresses. */
function readCoverage(x: Target, buf: Buffer): { addrs: [number, number][]; module: string } {
  const p = x.program, head = buf.toString('latin1', 0, 64);
  if (/^DRCOV VERSION/.test(head)) {
    const txt = buf.toString('latin1'), i = txt.indexOf('BB Table:'), n = Number(txt.slice(i).match(/BB Table:\s*(\d+)/)?.[1] ?? 0), nl = txt.indexOf('\n', i) + 1, mods = [...txt.slice(0, i).matchAll(/^(?:(?=.)\s)*(\d+),(.*)$/gm)].map((m) => ({ id: Number(m[1]), path: m[2].split(',').pop()!.trim(), cols: m[2].split(',').map((s) => s.trim()) }));
    const want = x.name.toLowerCase(), mine = mods.filter((m) => m.path.toLowerCase().split(/[\\/]/).pop() === want);
    if (!mine.length) throw new InputError(`The trace does not contain “${x.name}”. Modules: ${mods.map((m) => m.path.split(/[\\/]/).pop()).slice(0, 20).join(', ')}${mods.length > 20 ? `, and ${mods.length - 20} more` : ''}`);
    const ids = new Set(mine.map((m) => m.id)), addrs: [number, number][] = [];
    for (let k = 0, o = nl; k < n && o + 8 <= buf.length; k++, o += 8) if (ids.has(buf.readUInt16LE(o + 6))) addrs.push([p.imageBase + buf.readUInt32LE(o), buf.readUInt16LE(o + 4)]);
    return { addrs, module: mine[0].path };
  }
  const addrs: [number, number][] = [];
  for (const v of traceAddresses(buf.toString('utf8'))) { const raw = BigInt(/^0x/i.test(v) ? v : '0x' + v); let a = p.toOff(raw); if (!p.mapped(a) && p.mapped(p.imageBase + Number(raw))) a = p.imageBase + Number(raw); if (p.mapped(a)) addrs.push([a, 1]); }
  return { addrs, module: 'list of addresses' };
}

/** Arguments of a call written in pseudo-C, from the opening parenthesis (strings and parentheses respected). */
export function callArgs(text: string, open: number): string[] | null {
  const out: string[] = [];
  let depth = 0, cur = '', q = '';
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (q) { cur += ch; if (ch === '\\') { cur += text[++i] ?? ''; continue; } if (ch === q) q = ''; continue; }
    if (ch === '"' || ch === "'") { q = ch; cur += ch; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { depth++; cur += ch; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { if (depth === 0) { if (cur.trim() || out.length) out.push(cur.trim()); return out; } depth--; cur += ch; continue; }
    if (ch === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  return null;
}

export const navTools: Tool[] = [
  { name: 'call_args', group: 'flow', title: 'Call arguments', core: true, slow: true, desc: 'Values passed to each call of a function or an import (strings, constants, names), read in the callers\' pseudo-C: what GetProcAddress, dlsym, LoadLibrary, open, RegOpenKeyEx, CreateFile… receive.', input: { target: TARGET, func: t.req('called function or import'), filter: t.str('regex on the arguments'), limit: t.int('calling functions decompiled', { def: 30, min: 1, max: 500 }), offset: t.int('offset in the list of callers', { def: 0, min: 0 }), timeout: t.int('seconds per function', { def: 120, min: 5, max: 900 }) },
    run: async (a, c) => {
      const x = c.target();
      if (!x.isNative) throw new NotNative('call_args applies to native code; for .NET, Java or JavaScript, use search_code on the decompiled code.');
      const p = x.program, an = x.analysis, f = rx(a.filter), want = String(a.func), bare = (n: string) => n.replace(/^(__imp_|_imp__|j_|_+)/, '').replace(/@\d+$/, '').replace(/@plt$/, '');
      // Callee: function, import (by name, even decorated) and the relays that lead to it (PLT stubs, thunks)
      const T = new Set<number>();
      try { T.add(x.addr(want)); } catch { /* import name only */ }
      for (const m of p.imports) if (m.addr && (m.name === want || bare(m.name) === bare(want) || shortName(m.name) === want)) T.add(m.addr);
      for (const g of an.list) if (g.isImport && (g.name === want || bare(g.name) === bare(want))) T.add(g.addr);
      if (!T.size) throw new InputError(`No function or import named “${want}”. See functions or inspect view=imports.`);
      for (let changed = true; changed;) { changed = false; for (const g of an.list) if (g.thunk !== undefined && T.has(g.thunk) && !T.has(g.addr)) { T.add(g.addr); changed = true; } }
      const sites = new Map<number, Set<number>>();
      for (const t0 of T) for (const r of an.xrefs.toRange(t0)) {
        if (r.kind !== XK.CALL && r.kind !== XK.JUMP) continue;
        const g = an.containing(r.from);
        if (!g || T.has(g.addr)) continue;
        if (!sites.has(g.addr)) sites.set(g.addr, new Set());
        sites.get(g.addr)!.add(r.from);
      }
      const names = new Set<string>();
      for (const t0 of T) { const n = an.nameOf(t0); for (const v of [n, shortName(n), bare(shortName(n))]) if (v && /^[\w$:~<>]+$/.test(v)) names.add(v); }
      const callers = [...sites.keys()].sort((m, n) => m - n), todo = callers.slice(a.offset, a.offset + a.limit);
      const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const re = new RegExp(`(?<![\\w$.>:])(?:${[...names].sort((m, n) => n.length - m.length).map(esc).join('|')})\\s*\\(`, 'g');
      const rows: any[] = [], seenStr = new Map<string, number>();
      let failed = 0;
      const done = await Promise.all(todo.map(async (g) => { try { return await x.decompiler.decompile(g, { signal: c.signal, timeoutMs: a.timeout * 1000 }); } catch { failed++; return null; } }));
      for (const r of done) {
        if (!r) continue;
        for (let i = 0; i < r.lines.length; i++) {
          let text = r.lines[i].text, k = i;
          if (!re.test(text)) { re.lastIndex = 0; continue; }
          re.lastIndex = 0;
          // Call split over several lines: gather up to the closing parenthesis
          while (k + 1 < r.lines.length && k - i < 6 && callArgs(text, text.search(re) + (text.match(re)?.[0].length ?? 0)) === null) { k++; text += ' ' + r.lines[k].text.trim(); re.lastIndex = 0; }
          for (const m of text.matchAll(re)) {
            const args = callArgs(text, m.index! + m[0].length);
            if (!args) continue;
            const joined = args.join(', ');
            if (f && !f.test(joined)) continue;
            for (const s of joined.match(/[LuU]?"(?:[^"\\]|\\.)*"/g) ?? []) seenStr.set(s, (seenStr.get(s) ?? 0) + 1);
            const at = r.lines[i].addr ?? r.lines.slice(i, k + 1).find((l) => l.addr !== undefined)?.addr;
            rows.push({ site: at !== undefined ? p.fmt(at) : '', function: r.name, arguments: args, line: text.trim().length > 240 ? text.trim().slice(0, 237) + '…' : text.trim() });
          }
          i = k;
        }
      }
      const readAt = rows.map((r) => (r.site ? p.toOff(BigInt(r.site.replace(/^.*?0x/, '0x'))) : -1)), lost: string[] = [];
      for (const g of todo) for (const s0 of sites.get(g) ?? []) if (!readAt.some((v) => v >= s0 - 0x40 && v <= s0 + 0x10)) lost.push(p.fmt(s0));
      const limits: string[] = [];
      if (lost.length) limits.push(`${plural(lost.length, 'site')} without a readable call in the pseudo-C (call through a pointer, merged or removed): ${lost.slice(0, 12).join(', ')}`);
      if (callers.length > todo.length) limits.push(`${callers.length} calling functions; decompiled ${a.offset}–${a.offset + todo.length} (offset/limit)`);
      if (failed) limits.push(`${plural(failed, 'caller')} not decompiled`);
      const calls = [...sites.values()].reduce((s, v) => s + v.size, 0);
      return { data: { callee: [...names][0] ?? want, callers: callers.length, sites: calls, calls_read: rows.length, ...(seenStr.size ? { strings: Object.fromEntries([...seenStr].sort((m, n) => n[1] - m[1]).slice(0, 60)) } : {}), calls: rows.length ? rows : 'no readable call in the pseudo-C (call through a pointer?)' }, limits, next: ['decompile', 'xrefs', 'trace'] };
    } },
  { name: 'address', group: 'data', title: 'Context of an address', core: true, desc: 'Everything about one or more addresses: VA, RVA, position in the file, segment, function, name, string, pointer, references, annotations; the target\'s bookmarks without an argument.', input: { target: TARGET, at: t.strs('addresses, names, file:0x400, rva:0x1000'), step: t.int('moves forward (+n) or back (-n) by n analyzed objects (functions, names, strings)', { def: 0 }) },
    run: (a, c) => { const x = c.target(), l = a.at ?? x.session.db.notes(x.sha256, 'bookmark').map((n: any) => x.program.fmt(n.addr)); return { data: l.length ? l.map((q: string) => context(x, hop(x, x.addr(q), a.step))) : 'no bookmark (annotate bookmark=…)' }; } },
  { name: 'instruction', group: 'native', title: 'Instruction details', desc: 'One instruction in detail: bytes, operands read and written, flags, required instruction set, stack effect, p-code.', input: { target: TARGET, at: t.req('address') }, run: (a, c) => { const x = c.target(); return { data: instruction(x, x.addr(a.at)) }; } },
  { name: 'calls', group: 'flow', title: 'Call sites', desc: 'All the calls of a function: direct target, import, computed through a register; for indirect calls, candidates drawn from virtual tables and pointer tables.', input: { target: TARGET, func: t.req('function'), candidates: t.int('candidates per indirect call', { def: 8 }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, f = x.func(a.func);
      const rows: any[] = f.calls.map((k) => ({ site: p.fmt(k.site), kind: k.tail ? 'tail jump' : k.ind ? 'through a register (resolved)' : p.importAt.has(k.target) ? 'import' : 'direct', target: an.nameOf(k.target), no_return: an.noreturn(k.target) || undefined }));
      const known = new Set(f.calls.map((k) => k.site));
      // Tables of pointers to code: runs of at least two consecutive pointers
      const tables = x.slot('fnptrs', () => { const ps = p.psize, l = [...p.ptrs].filter(([, v]) => an.funcs.has(v)).sort((m, n) => m[0] - n[0]), out: { at: number; fns: number[] }[] = []; for (const [k, v] of l) { const z = out[out.length - 1]; if (z && k === z.at + z.fns.length * ps) z.fns.push(v); else out.push({ at: k, fns: [v] }); } return out.filter((z) => z.fns.length > 1); });
      for (const s of f.icalls) {
        if (known.has(s)) continue;
        const l = disassemble(p, an, s, { count: 1, thumb: an.isThumb(f.addr) })[0], m = l?.text.match(/\+\s*(0x[0-9a-f]+|\d+)\s*\]|#(0x[0-9a-f]+)\]|,\s*(0x[0-9a-f]+)\(/i), off = m ? Number(m[1] ?? m[2] ?? m[3]) : 0, idx = off % p.psize === 0 ? off / p.psize : -1;
        const cand = m && idx >= 0 ? tables.filter((z: any) => z.fns.length > idx).map((z: any) => an.nameOf(z.fns[idx])) : [];
        rows.push({ site: p.fmt(s), kind: 'indirect', instruction: l?.text, location: m ? `entry ${idx}` : undefined, candidates: [...new Set(cand)].slice(0, a.candidates), total_candidates: new Set(cand).size || undefined });
      }
      for (const s of f.itails) rows.push({ site: p.fmt(s), kind: 'indirect tail jump', instruction: disassemble(p, an, s, { count: 1, thumb: an.isThumb(f.addr) })[0]?.text });
      return { data: { function: an.display(f), calls: rows } };
    } },
  { name: 'trace', group: 'flow', title: 'Follow a feature', core: true, desc: 'Starts from a word (displayed text, name, import, constant) and walks back: matching strings and symbols, functions that use them, callers up to the entry points and exports.', input: { target: TARGET, query: t.req('text, regex, name or import'), depth: t.int('levels of callers', { def: 6, min: 1, max: 20 }), limit: t.int('maximum number of functions', { def: 20 }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, re = rx(a.query)!, seeds = new Map<number, Set<string>>(), add = (f: Func | undefined, why: string) => { if (f) seeds.set(f.addr, (seeds.get(f.addr) ?? new Set()).add(why)); };
      for (const s of x.strings.list) if (re.test(s.text)) for (const r of an.xrefs.toRange(s.addr)) add(an.containing(r.from), `string ${JSON.stringify(cutText(s.text, 60))}`);
      for (const m of p.imports) if (re.test(m.name) && m.addr) for (const r of an.xrefs.toRange(m.addr)) add(an.containing(r.from), `import ${m.name}`);
      for (const f of an.list) { const d = an.display(f); if (re.test(d) && !f.isImport) add(f, 'name of the function'); else if (f.isImport && re.test(d)) for (const r of an.callers(f.addr)) add(an.containing(r.from), `import ${d}`); }
      const exp = new Set(p.exports.map((e) => e.addr)), root = (f: Func) => f.addr === p.entry || exp.has(f.addr);
      const chains = [...seeds].slice(0, a.limit).map(([addr, why]) => {
        const f = an.funcs.get(addr)!, prev = new Map<number, number>([[addr, -1]]);
        let layer = [addr], end: number | undefined = root(f) ? addr : undefined;
        for (let d = 0; d < a.depth && layer.length && end === undefined; d++) { const next: number[] = []; for (const n of layer) for (const r of an.callers(n)) { const g = an.containing(r.from); if (!g || prev.has(g.addr)) continue; prev.set(g.addr, n); next.push(g.addr); if (root(g)) { end = g.addr; break; } } layer = next; }
        let path: number[] = [];
        for (let n = end ?? [...prev.keys()].pop()!; n !== -1 && n !== undefined; n = prev.get(n)!) path.push(n);
        return { function: `${an.display(f)} ${p.fmt(addr)}`, reason: cutList([...why], 6), path: path.map((n) => an.nameOf(n)).join(' → '), reached: end !== undefined ? (end === p.entry ? 'entry point' : 'export') : 'root not reached', calls: cutList([...new Set(f.calls.map((k) => an.nameOf(k.target)))], 20) };
      });
      return { data: chains.length ? chains : `Nothing matches “${a.query}”.`, limits: seeds.size > a.limit ? [`${plural(seeds.size, 'function')} involved`] : [], next: ['decompile', 'callgraph', 'xrefs'] };
    } },
  { name: 'slice', group: 'flow', title: 'Data flow', desc: 'Follows a variable or a parameter in a function\'s pseudo-C: where its value comes from (backward) or what it influences (forward). Textual approximation, without alias analysis.', input: { target: TARGET, func: t.req('function'), variable: t.str('variable or parameter (otherwise: list)'), direction: t.oneOf(['backward', 'forward'], 'direction', { def: 'backward' }) },
    run: async (a, c) => {
      const x = c.target(), f = x.func(a.func), r = await x.decompiler.decompile(f.addr, { signal: c.signal }), vars = new Set([...r.params, ...r.locals].map((v) => v.name));
      for (const l of r.lines) for (const m of l.text.matchAll(/\b(?:param_\d+|[a-z]{1,4}Var\d+|[a-z]*Stack_[0-9a-f]+|g_[0-9a-f]+|local_\w+)\b/g)) vars.add(m[0]);
      if (!a.variable) return { data: { function: r.name, parameters: r.params, variables: r.locals } };
      if (!vars.has(a.variable)) throw new InputError(`Unknown variable: “${a.variable}”. Present: ${[...vars].slice(0, 40).join(', ')}${vars.size > 40 ? `, and ${vars.size - 40} more` : ''}`);
      const l = dataflow(r.lines.map((q) => q.text), vars, a.variable, a.direction === 'forward');
      return { text: `// ${r.name} — ${a.direction === 'forward' ? 'what' : 'where'} ${a.variable}${a.direction === 'forward' ? ' influences' : ' comes from'}\n${l.map((q) => `${String(q.line).padStart(5)}  ${q.text}   // ${q.why}`).join('\n') || '// no line'}`, limits: ['textual tracking: pointer aliases are not resolved'] };
    } },
  { name: 'coverage', group: 'dynamic', title: 'Execution coverage', desc: 'Imports a trace (drcov from DynamoRIO/Frida/Lighthouse, or a list of addresses) and shows the functions and blocks executed; difference between two traces.', input: { target: TARGET, path: t.req('trace file'), minus: t.str('second trace to subtract'), limit: t.int('functions', { def: 60 }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, load = (f: string) => readCoverage(x, c.session.readFile(f)), cov = load(a.path), hit = new Set<number>();
      const mark = (l: [number, number][], s: Set<number>) => { for (const [at] of l) { const f = an.containing(at); if (!f) continue; const b = f.blocks.find((q) => at >= q.start && at < q.end); if (b) s.add(b.start); } };
      mark(cov.addrs, hit);
      if (a.minus) { const o = new Set<number>(); mark(load(a.minus).addrs, o); for (const b of o) hit.delete(b); }
      const rows = an.list.map((f) => ({ f, n: f.blocks.filter((b) => hit.has(b.start)).length })).filter((q) => q.n).sort((m, n) => n.n - m.n), blocks = an.list.reduce((m, f) => m + f.blocks.length, 0);
      return { data: { module: cov.module, entries: cov.addrs.length, functions: `${rows.length}/${an.funcs.size}`, blocks: `${hit.size}/${blocks}`, executed: rows.slice(0, a.limit).map(({ f, n }) => ({ function: an.display(f), address: p.fmt(f.addr), blocks: `${n}/${f.blocks.length}` })) }, limits: rows.length > a.limit ? [`${plural(rows.length, 'function')} executed`] : [] };
    } },
  { name: 'progress', group: 'knowledge', title: 'Progress', desc: 'Where the analysis of the target stands: functions named, commented, typed, evidence collected, open questions, largest functions still anonymous.', input: { target: TARGET, limit: t.int('functions suggested', { def: 15 }) },
    run: (a, c) => {
      const x = c.target(), db = c.session.db, notes = db.notes(x.sha256), by = (k: string) => notes.filter((n) => n.kind === k).length, q = db.unknowns(x.sha256), out: any = { annotations: { names: by('name'), comments: by('comment'), prototypes: by('proto'), types: by('dtype'), bookmarks: by('bookmark') }, evidence: db.listEvidence(x.sha256, 100000).length, questions: { open: q.filter((z) => z.status === 'open').length, total: q.length } };
      if (x.isNative) { const an = x.analysis, own = an.list.filter((f) => !f.isImport), anon = own.filter((f) => /^(sub|thunk_sub)_/.test(f.name)); out.functions = { total: own.length, named: own.length - anon.length, anonymous: anon.length }; out.to_review = anon.sort((m, n) => an.callers(n.addr).length * Math.sqrt(n.size) - an.callers(m.addr).length * Math.sqrt(m.size)).slice(0, a.limit).map((f) => ({ function: an.display(f), size: f.size, callers: an.callers(f.addr).length })); }
      return { data: out };
    } },
  { name: 'evidence_import', group: 'knowledge', title: 'Import evidence', writes: true, desc: 'Reads back a JSON export produced by evidence_export (same target, recognized by its hash): annotations, questions and evidence.', input: { target: TARGET, path: t.req('JSON file') },
    run: (a, c) => {
      const x = c.target(), db = c.session.db;
      let j: any;
      try { j = JSON.parse(readFileSync(c.session.path(a.path), 'utf8')); } catch (e: any) { throw new InputError(`Unreadable batch: ${e.message}`); }
      // Exports written by Revelix 2.x may carry French keys and question states: both forms are read.
      const sha = j.sha256 ?? j.target?.sha256 ?? j.cible?.sha256;
      if (sha && sha !== x.sha256) throw new InputError(`This export is about another target (sha256 ${String(sha).slice(0, 16)}…).`);
      let notes = 0, ev = 0, qs = 0;
      const addr = (v: any) => (typeof v === 'number' ? v : x.isNative ? x.program.toOff(BigInt(String(v))) : Number(v) || 0);
      for (const n of j.annotations ?? j.notes ?? []) { db.setNote(x.sha256, n.kind ?? n.genre, addr(n.addr ?? n.address ?? n.adresse), n.key ?? n.cle ?? '', n.value ?? n.valeur); notes++; }
      for (const e of j.evidence ?? j.preuves ?? []) { db.addEvidence(x.sha256, e.tool ?? e.outil ?? 'import', e.args ?? {}, e.result ?? e.resultat ?? '', cutText(String(e.summary ?? e.resume ?? ''), 300)); ev++; }
      for (const q of j.questions ?? j.unknowns ?? []) { const id = db.addUnknown(x.sha256, q.question), st = LEGACY_STATE[q.status] ?? q.status; if (st && st !== 'open') db.updateUnknown(id, st, q.resolution, q.evidence); qs++; }
      x.invalidate();
      return { data: { annotations: notes, evidence: ev, questions: qs }, noEvidence: true };
    } },
];
