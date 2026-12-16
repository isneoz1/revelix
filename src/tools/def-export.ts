// Export of names, comments and prototypes to other tools: IDA (IDC, IDAPython), Ghidra, Binary Ninja,
// rizin/radare2, x64dbg (JSON database), CSV. Addresses are relative to the image base when the tool
// allows it: the script stays correct if the other tool loads the binary elsewhere (library, PIE).
import { existsSync } from 'node:fs';
import { basename } from 'node:path';
import { t, InputError, NotNative } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { writeNew } from '../util/write.ts';
import { plural } from '../util/cut.ts';

interface Item { rva: number; va: number; kind: 'name' | 'comment' | 'fcomment' | 'proto'; text: string }
const FORMATS = ['idc', 'idapython', 'ghidra', 'binja', 'rizin', 'x64dbg', 'csv'] as const;
const DEFAULT = /^(sub|thunk_sub|j_sub|loc|FUN|LAB|DAT|unk|nullsub)_[0-9a-f]+$|^entry$/i;

/** What is worth carrying over: chosen names (symbols, debug information, annotations, recovered names) and annotations. */
function collect(x: Target, source: string, f: RegExp | null): Item[] {
  const p = x.program, an = x.analysis, base = p.imageBase, out: Item[] = [], notes = x.session.db.notes(x.sha256);
  const add = (va: number, kind: Item['kind'], text: string) => { if (!text || (f && !f.test(text))) return; out.push({ va, rva: va - base, kind, text }); };
  const named = new Set<number>();
  for (const n of notes) if (n.kind === 'name' && n.value) { add(n.addr, 'name', String(n.value)); named.add(n.addr); }
  if (source === 'all') {
    for (const g of an.list) if (!g.isImport && !named.has(g.addr) && g.name && !DEFAULT.test(g.name)) { add(g.addr, 'name', g.name); named.add(g.addr); }
    for (const s of p.symsAt.values()) if (s.kind === 'data' && !named.has(s.addr) && s.name && !DEFAULT.test(s.name) && p.mapped(s.addr)) { add(s.addr, 'name', s.name); named.add(s.addr); }
  }
  for (const n of notes) {
    if (n.kind === 'comment' && n.value) add(n.addr, an.funcs.has(n.addr) ? 'fcomment' : 'comment', String(n.value));
    if (n.kind === 'proto' && n.value) add(n.addr, 'proto', String(n.value));
  }
  return out.sort((a, b) => a.va - b.va || a.kind.localeCompare(b.kind));
}
const q = (s: string) => JSON.stringify(s); // escaped string valid in C, Python and JSON
const ident = (s: string) => s.replace(/\s+/g, '_');
const hx = (v: number) => '0x' + Math.max(0, v).toString(16);

function render(fmt: typeof FORMATS[number], x: Target, items: Item[]): string {
  const mod = basename(x.name), head = `Opsis — ${plural(items.length, 'item')} for ${mod} (sha256 ${x.sha256.slice(0, 16)}…)`;
  switch (fmt) {
    case 'idc': return [`// ${head}`, '#include <idc.idc>', 'static main() {', '  auto b = get_imagebase();',
      ...items.map((i) => i.kind === 'name' ? `  set_name(b + ${hx(i.rva)}, ${q(ident(i.text))}, SN_NOWARN | SN_NOCHECK | SN_FORCE);` : i.kind === 'proto' ? `  SetType(b + ${hx(i.rva)}, ${q(((v) => (v.endsWith(';') ? v : v + ';'))(i.text.trimEnd()))});` : i.kind === 'fcomment' ? `  set_func_cmt(b + ${hx(i.rva)}, ${q(i.text)}, 1);` : `  set_cmt(b + ${hx(i.rva)}, ${q(i.text)}, 0);`), '}', ''].join('\n');
    case 'idapython': return [`# ${head}`, 'import idc, idaapi, ida_name', 'b = idaapi.get_imagebase()',
      ...items.map((i) => i.kind === 'name' ? `idc.set_name(b + ${hx(i.rva)}, ${q(ident(i.text))}, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE)` : i.kind === 'proto' ? `idc.SetType(b + ${hx(i.rva)}, ${q(((v) => (v.endsWith(';') ? v : v + ';'))(i.text.trimEnd()))})` : i.kind === 'fcomment' ? `idc.set_func_cmt(b + ${hx(i.rva)}, ${q(i.text)}, 1)` : `idc.set_cmt(b + ${hx(i.rva)}, ${q(i.text)}, 0)`), ''].join('\n');
    case 'ghidra': return [`# ${head}`, '# Ghidra: Window > Script Manager, or pyghidra; addresses relative to the image base.', 'from ghidra.program.model.symbol import SourceType',
      'b = currentProgram.getImageBase()', 'fm = currentProgram.getFunctionManager()',
      'def rename(o, n):', '    a = b.add(o)', '    f = fm.getFunctionAt(a)', '    if f is not None: f.setName(n, SourceType.USER_DEFINED)', '    else: createLabel(a, n, True, SourceType.USER_DEFINED)',
      ...items.map((i) => i.kind === 'name' ? `rename(${hx(i.rva)}, ${q(ident(i.text))})` : i.kind === 'proto' ? `setPlateComment(b.add(${hx(i.rva)}), ${q('prototype: ' + i.text)})` : i.kind === 'fcomment' ? `setPlateComment(b.add(${hx(i.rva)}), ${q(i.text)})` : `setEOLComment(b.add(${hx(i.rva)}), ${q(i.text)})`), ''].join('\n');
    case 'binja': return [`# ${head}`, '# Binary Ninja: Python console or “Run Script”; addresses relative to the start of the view.', 'from binaryninja import Symbol, SymbolType', 'b = bv.start',
      'def rename(o, n):', '    a = b + o', '    t = SymbolType.FunctionSymbol if bv.get_function_at(a) else SymbolType.DataSymbol', '    bv.define_user_symbol(Symbol(t, a, n))',
      ...items.map((i) => i.kind === 'name' ? `rename(${hx(i.rva)}, ${q(i.text)})` : i.kind === 'proto' ? `bv.set_comment_at(b + ${hx(i.rva)}, ${q('prototype: ' + i.text)})` : `bv.set_comment_at(b + ${hx(i.rva)}, ${q(i.text)})`), ''].join('\n');
    case 'rizin': return [`# ${head}`, `# rizin/radare2: “. file”; addresses as Opsis sees them (base ${hx(x.program.imageBase)}).`,
      ...items.map((i) => i.kind === 'name' ? (x.analysis.funcs.has(i.va) ? `af @ ${hx(i.va)}\nafn ${ident(i.text).replace(/[^\w.:$@?<>~-]/g, '_')} @ ${hx(i.va)}` : `f ${ident(i.text).replace(/[^\w.:$@?<>~-]/g, '_')} @ ${hx(i.va)}`) : `CCu base64:${Buffer.from(i.kind === 'proto' ? 'prototype: ' + i.text : i.text).toString('base64')} @ ${hx(i.va)}`), ''].join('\n');
    case 'x64dbg': {
      const rows = (k: Item['kind'][]) => items.filter((i) => k.includes(i.kind)).map((i) => ({ module: mod.toLowerCase(), address: hx(i.rva), manual: true, text: i.kind === 'proto' ? `prototype: ${i.text}` : i.text }));
      return JSON.stringify({ labels: rows(['name']), comments: rows(['comment', 'fcomment', 'proto']) }, null, 1) + '\n';
    }
    case 'csv': return ['address;rva;kind;text', ...items.map((i) => `${hx(i.va)};${hx(i.rva)};${i.kind};"${i.text.replace(/"/g, '""')}"`)].join('\n') + '\n';
  }
}

export const exportTools: Tool[] = [
  {
    name: 'export_names', group: 'types', title: 'Export to other tools', desc: 'Names, comments and prototypes (analysis and annotations) as a ready-to-load script: IDA (IDC, IDAPython), Ghidra, Binary Ninja, rizin/radare2, x64dbg database, CSV. Addresses relative to the image base when the tool allows it. Without path, the script is shown.',
    input: { target: TARGET, format: t.oneOf(FORMATS, 'format', { def: 'idapython' }), source: t.oneOf(['all', 'annotations'] as const, 'names to carry over: all chosen names, or only the annotations', { def: 'all' }), filter: t.str('regex on the names and texts'), path: t.str('output file (otherwise: rendered text)') },
    run: (a, c) => {
      const x = c.target();
      if (!x.isNative) throw new NotNative('export_names applies to native code (PE, ELF, Mach-O, raw binary).');
      let f: RegExp | null = null;
      if (a.filter) { try { f = new RegExp(a.filter, 'i'); } catch { throw new InputError(`Invalid regular expression: ${a.filter}`); } }
      const items = collect(x, a.source, f), script = render(a.format, x, items);
      const by = (k: string) => items.filter((i) => i.kind === k).length, counts = { names: by('name'), comments: by('comment') + by('fcomment'), prototypes: by('proto') };
      if (!a.path) return { text: script, data: undefined, limits: items.length ? [] : ['nothing to export: neither a chosen name nor an annotation'] };
      const out = c.session.path(a.path);
      if (existsSync(out)) throw new InputError(`“${out}” already exists: choose another name.`);
      c.session.need('write', 'the export');
      writeNew(out, script);
      return { data: { file: out, format: a.format, ...counts }, noEvidence: true };
    },
    writes: true,
  },
];
