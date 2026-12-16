// Strings that “strings” does not see: built on the stack, or masked by a one-byte XOR / addition.
import { t, InputError, NotNative } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { stackStrings, xorSearch } from '../native/hidden.ts';
import { plural } from '../util/cut.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };

export const hiddenTools: Tool[] = [
  {
    name: 'stack_strings', group: 'data', title: 'Strings built on the stack', desc: 'Strings written byte by byte into the stack frame (mov [rsp+n], imm; register loaded then copied; push imm32), invisible to strings: x86 and x64. Per function, with the address of the first write.',
    input: { target: TARGET, func: t.str('function (otherwise: all)'), min: t.int('characters at least', { def: 4, min: 2, max: 64 }), filter: t.str('regex on the text'), limit: t.int('results', { def: 200, min: 1, max: 20000 }) },
    run: (a, c) => {
      const x = c.target();
      if (!x.isNative) throw new NotNative('stack_strings applies to x86/x64 native code.');
      const p = x.program, an = x.analysis;
      if (p.arch.cpu !== 'x86' && p.arch.cpu !== 'x64') throw new InputError(`Processor ${p.arch.display}: stack_strings only handles x86 and x64.`);
      const f = rx(a.filter), fns = a.func ? [x.func(a.func)] : an.list.filter((g) => !g.isImport), rows: any[] = [];
      let total = 0;
      for (const g of fns) for (const s of stackStrings(p, g, a.min)) {
        if (f && !f.test(s.text)) continue;
        total++;
        if (rows.length < a.limit) rows.push({ address: p.fmt(s.at), function: an.display(g), text: s.text, ...(s.wide ? { encoding: 'utf16le' } : {}) });
      }
      return { data: rows.length ? rows : 'no string built on the stack', limits: total > rows.length ? [`${plural(total, 'string')}, ${rows.length} shown (limit)`] : [], next: ['decompile', 'xrefs'] };
    },
  },
  {
    name: 'xor_search', group: 'data', title: 'XOR-masked strings', desc: 'Text masked by a one-byte XOR or addition (addresses, URLs, APIs, paths, PE header “This program…”): key, position and decoded text. A single pass whatever the number of keys.',
    input: { target: TARGET, min: t.int('characters at least', { def: 6, min: 4, max: 200 }), filter: t.str('regex on the decoded text'), limit: t.int('results', { def: 100, min: 1, max: 5000 }) },
    run: (a, c) => {
      const x = c.target(), f = rx(a.filter), hits = xorSearch(x.data, { min: a.min, max: 20000 }).filter((h) => !f || f.test(h.text));
      const p = x.isNative ? x.program : null, va = (o: number) => { if (!p) return undefined; const s = p.segs.find((g) => g.fileOff >= 0 && o >= g.fileOff && o < g.fileOff + g.data.length); return s ? p.fmt(s.start + o - s.fileOff) : undefined; };
      const keys = new Map<string, number>();
      for (const h of hits) { const k = `${h.method} 0x${h.key.toString(16).padStart(2, '0')}`; keys.set(k, (keys.get(k) ?? 0) + 1); }
      const rows = hits.slice(0, a.limit).map((h) => ({ offset: '0x' + h.off.toString(16), ...(va(h.off) ? { address: va(h.off) } : {}), method: h.method, key: '0x' + h.key.toString(16).padStart(2, '0'), marker: h.marker, text: h.text.length > 200 ? h.text.slice(0, 197) + '…' : h.text }));
      return { data: rows.length ? { keys: Object.fromEntries([...keys].sort((m, n) => n[1] - m[1])), results: rows } : 'no text masked by one byte (XOR or addition) found', limits: [...(hits.length > rows.length ? [`${plural(hits.length, 'result')}, ${rows.length} shown (limit)`] : []), ...(hits.length >= 20000 ? ['the search stopped at 20,000 masked texts'] : []), ...(x.data.length > 64 << 20 ? ['only the first 64 MiB of the file were searched'] : [])], next: ['read', 'scan_embedded'] };
    },
  },
];
