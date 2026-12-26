// CMSIS-SVD: the description of a microcontroller (peripherals, registers, bit fields, named values), as vendors publish
// it. Everything the format allows is expanded: derivedFrom at every level, clusters inside clusters, dim arrays.
import { child as kid, childrenOf as kids, parseXml, type XNode } from '../util/xml.ts';

export interface SvdField { name: string; lsb: number; width: number; values?: Map<number, string> }
export interface SvdRegister { name: string; off: number; size: number; fields: SvdField[]; desc?: string }
export interface SvdPeripheral { name: string; base: number; size: number; group?: string; registers: SvdRegister[]; desc?: string }
export interface Svd { name: string; vendor?: string; cpu?: string; peripherals: SvdPeripheral[]; interrupts: Map<number, string>; notes: string[] }

const MAX = 400_000;
/** 0x…, #binary with “x” bits, decimal; NaN when absent. */
const num = (s: string | undefined): number => {
  if (s === undefined) return NaN;
  const t = s.trim().replace(/^\+/, '').toLowerCase();
  if (/^0x[0-9a-f]+$/.test(t)) return Number(t);
  if (/^(?:#|0b)[01x]+$/.test(t)) return parseInt(t.replace(/^(?:#|0b)/, '').replace(/x/g, '0'), 2);
  return /^\d+$/.test(t) ? Number(t) : NaN;
};
const txt = (n: XNode | undefined, tag: string) => kid(n, tag)?.text.trim() || undefined;

/** Names and offsets of an element that stands for several (dim, dimIncrement, dimIndex). */
function repeat(n: XNode, name: string): [string, number][] {
  const d = num(txt(n, 'dim')), inc = num(txt(n, 'dimIncrement'));
  if (!(d > 0) || !Number.isFinite(inc)) return [[name.replace(/\[?%s\]?/g, ''), 0]];
  const given = txt(n, 'dimIndex'), r = given && /^(\d+)-(\d+)$/.exec(given), letters = given && /^([A-Z])-([A-Z])$/.exec(given);
  const l = r ? Array.from({ length: Math.min(d, Number(r[2]) - Number(r[1]) + 1) }, (_, i) => String(Number(r[1]) + i)) : letters ? Array.from({ length: letters[2].charCodeAt(0) - letters[1].charCodeAt(0) + 1 }, (_, i) => String.fromCharCode(letters[1].charCodeAt(0) + i)) : given ? given.split(',').map((x) => x.trim()) : [];
  return Array.from({ length: Math.min(d, 4096) }, (_, i) => [name.includes('%s') ? name.replace(/%s/g, l[i] ?? String(i)) : `${name}${l[i] ?? i}`, i * inc] as [string, number]);
}

export function parseSvd(xml: string): Svd {
  const doc = parseXml(xml, 8_000_000), dev = doc.name === 'device' ? doc : kid(doc, 'device');
  if (!dev) throw new Error('not a CMSIS-SVD description (<device> missing)');
  const notes: string[] = [], out: Svd = { name: txt(dev, 'name') ?? '', vendor: txt(dev, 'vendor'), cpu: txt(kid(dev, 'cpu'), 'name'), peripherals: [], interrupts: new Map(), notes };
  const unit = num(txt(dev, 'size')) || num(txt(dev, 'width')) || 32, per = kids(kid(dev, 'peripherals'), 'peripheral'), byName = new Map(per.map((p) => [txt(p, 'name') ?? '', p]));
  let count = 0, cut = false, loops = 0;
  /** The element completed by what it derives from: its own children win. */
  const derived = (n: XNode, find: (name: string) => XNode | undefined, deep = 0): XNode => {
    const from = n.attrs.derivedFrom; if (!from) return n;
    if (deep > 16) { loops++; return n; }
    const base = find(from); if (!base || base === n) { notes.push(`derivedFrom=“${from}” not found`); return n; }
    const b = derived(base, find, deep + 1), own = new Set(n.children.map((k) => k.name));
    return { ...n, children: [...n.children, ...b.children.filter((k) => !own.has(k.name) && !/^(?:dim|dimIncrement|dimIndex|dimName)$/.test(k.name))] };
  };
  const enums = new Map<string, XNode>();
  const fieldsOf = (r: XNode): SvdField[] => {
    const l = kids(kid(r, 'fields'), 'field'), res: SvdField[] = [];
    for (const f0 of l) {
      const f = derived(f0, (x) => l.find((q) => txt(q, 'name') === x.split('.').pop())), name = txt(f, 'name'); if (!name) continue;
      let lsb = num(txt(f, 'bitOffset') ?? txt(f, 'lsb')), width = num(txt(f, 'bitWidth')); const msb = num(txt(f, 'msb')), range = /\[(\d+):(\d+)\]/.exec(txt(f, 'bitRange') ?? '');
      if (range) { lsb = Number(range[2]); width = Number(range[1]) - lsb + 1; } else if (Number.isNaN(width)) width = Number.isFinite(msb) ? msb - lsb + 1 : 1;
      if (!(lsb >= 0) || !(width > 0)) continue;
      const values = new Map<number, string>();
      for (const e0 of kids(f, 'enumeratedValues')) { const en = txt(e0, 'name'); if (en) enums.set(en, e0); const e = derived(e0, (x) => enums.get(x.split('.').pop()!)); for (const v of kids(e, 'enumeratedValue')) { const k = num(txt(v, 'value')), vn = txt(v, 'name'); if (vn && Number.isFinite(k) && !values.has(k)) values.set(k, vn); } }
      for (const [nm, o] of repeat(f, name)) res.push({ name: nm, lsb: lsb + o, width, ...(values.size ? { values } : {}) });
    }
    return res.sort((a, b) => a.lsb - b.lsb);
  };
  /** Is it this element, or one of those it stands for? */
  const named = (k: XNode, want: string) => { const n = txt(k, 'name'); return n === want || (!!n && n.includes('%s') && n.length <= want.length + 4 && repeat(k, n).some(([x]) => x === want)); };
  const walk = (list: XNode, at: number, prefix: string, size: number, to: SvdRegister[], deep: number, scope: XNode[]) => {
    if (deep > 12) { loops++; return; }
    const near = [list, ...scope], find = (x: string): XNode | undefined => { const last = x.split('.').pop()!; for (const s of near) { const r = s.children.find((k) => (k.name === 'register' || k.name === 'cluster') && named(k, last)); if (r) return r; } for (const p of per) { const r = kid(p, 'registers')?.children.find((k) => named(k, last)); if (r) return r; } return undefined; };
    for (const k0 of list.children) {
      if (k0.name !== 'register' && k0.name !== 'cluster') continue;
      const k = derived(k0, find), name = txt(k, 'name'), o = num(txt(k, 'addressOffset')); if (!name || !Number.isFinite(o)) continue;
      const sz = num(txt(k, 'size')) || size;
      if (k.name === 'cluster') { for (const [nm, d] of repeat(k, name)) { if (count > MAX) { cut = true; return; } walk(k, at + o + d, prefix + nm + '.', sz, to, deep + 1, near); } continue; }
      const fields = fieldsOf(k);
      for (const [nm, d] of repeat(k, name)) { if (++count > MAX) { cut = true; return; } to.push({ name: prefix + nm, off: at + o + d, size: sz / 8, fields }); }
    }
  };
  for (const p0 of per) {
    const p = derived(p0, (x) => byName.get(x)), name = txt(p, 'name'), base = num(txt(p, 'baseAddress')); if (!name || !Number.isFinite(base)) continue;
    for (const i of kids(p0, 'interrupt')) { const v = num(txt(i, 'value')), n = txt(i, 'name'); if (n && Number.isFinite(v) && !out.interrupts.has(v)) out.interrupts.set(v, n); }
    const regs: SvdRegister[] = [], r = kid(p, 'registers'); if (r) walk(r, 0, '', num(txt(p, 'size')) || unit, regs, 0, []);
    let size = 0; for (const a of kids(p, 'addressBlock')) { const e = (num(txt(a, 'offset')) || 0) + (num(txt(a, 'size')) || 0); if (e > size) size = e; }
    for (const x of regs) size = Math.max(size, x.off + x.size);
    regs.sort((a, b) => a.off - b.off || a.size - b.size);
    for (const [nm, d] of repeat(p, name)) out.peripherals.push({ name: nm, base: base + d, size, group: txt(p, 'groupName'), registers: regs });
  }
  if (cut) notes.push(`more than ${MAX} registers: the rest is not read`);
  if (loops) notes.push(`${loops} definitions nested too deep or derived from themselves, left incomplete`);
  out.peripherals.sort((a, b) => a.base - b.base);
  return out;
}
