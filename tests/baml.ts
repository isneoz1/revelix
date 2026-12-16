// BAML and .resources writers for the tests: just what the document of tests/dotnet.test.ts needs.
const u16 = (v: number) => { const b = Buffer.alloc(2); b.writeInt16LE(v); return b; }, u32 = (v: number) => { const b = Buffer.alloc(4); b.writeInt32LE(v); return b; };
const len7 = (n: number): Buffer => { const l: number[] = []; for (; n > 127; n >>>= 7) l.push((n & 127) | 128); l.push(n); return Buffer.from(l); };
const str = (s: string) => { const b = Buffer.from(s, 'utf8'); return Buffer.concat([len7(b.length), b]); };
/** Record with a fixed size, then with its size in front (the size counts itself). */
export const rec = (k: number, ...p: Buffer[]) => Buffer.concat([Buffer.from([k]), ...p]);
export const sized = (k: number, ...p: Buffer[]) => { const d = Buffer.concat(p); let n = d.length + 1; if (n > 127) n++; return Buffer.concat([Buffer.from([k]), len7(n), d]); };
export const B = { u16, u32, str };
export const HEAD = Buffer.concat([u32(12), Buffer.from('MSBAML', 'utf16le'), u16(0), u16(96), u16(0), u16(96), u16(0), u16(96)]);
const PRES = 'http://schemas.microsoft.com/winfx/2006/xaml/presentation', X = 'http://schemas.microsoft.com/winfx/2006/xaml';
export interface Names { type: (n: string) => number; prop: (n: string) => number }

/** A window: a dictionary with a deferred style, a grid, a named button with a handler, another one with a binding. */
export function bamlBytes(n?: Names): Buffer {
  const T = n?.type ?? ((k: string) => ({ Grid: -254, Button: -55, Style: -620, SolidColorBrush: -578, ResourceDictionary: -524 } as Record<string, number>)[k]), el = (t: number, f = 0) => rec(3, u16(t), Buffer.from([f])), end = rec(4);
  const keys = [sized(38, u16(0), u32(0), Buffer.from([0, 0]))], brush = Buffer.concat([el(T('SolidColorBrush')), sized(6, u16(21), u16(744), Buffer.from([1]), Buffer.from('4433ff80', 'hex')), end]);
  const key2 = Buffer.concat([rec(39, u16(T('Button')), Buffer.from([0]), u32(brush.length), Buffer.from([0, 0]))]), style = Buffer.concat([el(T('Style')), rec(34, u16(22), u16(T('Button'))), end]);
  return Buffer.concat([
    HEAD, rec(1, Buffer.alloc(6)),
    sized(28, u16(0), str('Demo, Version=0.0.0.0')), sized(29, u16(0), u16(0), str('Demo.Main')), el(0),
    sized(20, str(''), str(PRES), u16(0)), sized(20, str('x'), str(X), u16(0)), sized(20, str('my'), str('clr-namespace:Demo'), u16(0)),
    sized(31, u16(20), u16(T('Button')), Buffer.from([0]), str('Content')), sized(31, u16(21), u16(T('SolidColorBrush')), Buffer.from([0]), str('Color')), sized(31, u16(22), u16(T('Style')), Buffer.from([0]), str('TargetType')), sized(31, u16(23), u16(T('Grid')), Buffer.from([0]), str('Row')), sized(31, u16(24), u16(0), Buffer.from([0]), str('Resources')), sized(31, u16(25), u16(T('Grid')), Buffer.from([0]), str('Background')),
    sized(32, u16(0), str('accent')), sized(32, u16(1), str('Total')),
    rec(7, u16(24)), el(T('ResourceDictionary'), 2), rec(37, u32(0)), ...keys, key2, brush, style, end, rec(8),
    el(T('Grid')), rec(35, u16(25), u16(603), u16(0)),
    el(T('Grid')), sized(5, u16(23), str('1')), end,
    el(T('Button')), rec(45, u32(1)), sized(25, str('okButton'), u16(-1)), sized(5, u16(20), str('{literal} & "quoted"')), end,
    el(T('Button')), rec(45, u32(2)), sized(16, str('Cancel')), end,
    end, end, rec(2),
  ]);
}
/** .resources file (version 2) holding streams. */
export function resourcesBytes(files: Record<string, Buffer>): Buffer {
  const reader = Buffer.concat([str('System.Resources.ResourceReader, mscorlib'), str('System.Resources.RuntimeResourceSet')]), names = Object.keys(files);
  const hash = (s: string) => { let h = 5381; for (const c of s) h = (Math.imul(h, 33) ^ c.charCodeAt(0)) | 0; return h; }, order = names.map((k) => ({ k, h: hash(k) })).sort((a, b) => a.h - b.h);
  const data: Buffer[] = [], offs = new Map<string, number>(); let at = 0; for (const { k } of order) { offs.set(k, at); const d = Buffer.concat([Buffer.from([0x21]), u32(files[k].length), files[k]]); data.push(d); at += d.length; }
  const nm: Buffer[] = [], pos: number[] = []; let np = 0; for (const { k } of order) { const t = Buffer.from(k, 'utf16le'), d = Buffer.concat([len7(t.length), t, u32(offs.get(k)!)]); pos.push(np); nm.push(d); np += d.length; }
  let head = Buffer.concat([u32(0xbeefcace | 0), u32(1), u32(reader.length), reader, u32(2), u32(names.length), u32(0)]); while (head.length % 8) head = Buffer.concat([head, Buffer.from('P')]);
  const tables = Buffer.concat([...order.map((o) => u32(o.h)), ...pos.map(u32)]), start = head.length + tables.length + 4 + np;
  return Buffer.concat([head, tables, u32(start), ...nm, ...data]);
}
