// Hardware tool: what a firmware, a driver, a kernel or a boot loader does to the machine — chip recognized by the
// addresses it uses, registers read and written with the bits each access changes, privileged instructions, interrupts.
import { existsSync, readFileSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import type { Analysis, Func } from '../native/analyze.ts';
import type { Program } from '../native/program.ts';
import { TARGET } from './def-session.ts';
import { chip as chipNamed, chipNames, type Chip } from '../native/chips.ts';
import { machine, machineNames } from '../native/hwregs.ts';
import { bare, classify, cName, scanHardware, vectorName, wording, type Access, type Names, type Scan } from '../native/hardware.ts';
import { effect, type Special } from '../native/privileged.ts';
import { hardwareView, type HardwareView } from '../native/hwview.ts';
import { bitList, facts, find, hardwareArea, near, peripherals, role, statement, type Found } from '../native/hwreport.ts';
import { throughSystem } from '../native/osaccess.ts';
import { parseSvd } from '../formats/svd.ts';
import { cutText, plural } from '../util/cut.ts';

const VIEWS = ['overview', 'registers', 'accesses', 'instructions', 'vectors', 'chips'] as const;
const X = (n: number | bigint) => '0x' + n.toString(16);
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const page = <T>(l: T[], a: any): { items: T[]; more: string[] } => { const off = a.offset, lim = a.limit; return { items: l.slice(off, off + lim), more: l.length > off + lim || off ? [`${plural(l.length, 'item')} in all, showing ${Math.min(off + 1, l.length)}–${Math.min(off + lim, l.length)} (offset/limit to continue)`] : [] }; };
const few = (l: string[], n = 4, sep = ', '): string => (l.length > n ? `${l.slice(0, n).join(sep)}${sep === ', ' ? '' : sep.trimEnd()} and ${l.length - n} more` : l.join(sep));
/** The most frequent first: “PRIMASK ×42, WFI ×14”. */
const often = (l: string[], n: number, sep = ', '): string => { const m = new Map<string, number>(); for (const s of l) m.set(s, (m.get(s) ?? 0) + 1); return few([...m].sort((a, b) => b[1] - a[1]).map(([s, k]) => (k > 1 ? `${s} ×${k}` : s)), n, sep); };

/** Chip chosen earlier for this file, kept in the knowledge base: applied as soon as the program is analyzed. */
export function restoreChip(x: Target, an: Analysis): void {
  for (const n of x.session.db.notes(x.sha256, 'chip')) {
    if (n.key === 'svd') { try { if (existsSync(n.value)) hardwareView(an).choose({ svd: parseSvd(readFileSync(n.value, 'utf8')) }); } catch { /* file moved or damaged: the chip is recognized again */ } }
    else hardwareView(an).choose({ chip: n.value });
  }
}
function choose(c: Ctx, x: Target, v: HardwareView, a: any, limits: string[]): void {
  const db = c.session.db, clear = () => { for (const n of db.notes(x.sha256, 'chip')) db.setNote(x.sha256, 'chip', 0, n.key, null); };
  if (a.svd) {
    const f = c.session.path(a.svd); if (!existsSync(f)) throw new InputError(`SVD file not found: ${f}`);
    const s = parseSvd(readFileSync(f, 'utf8')); if (!s.peripherals.length) throw new InputError(`“${a.svd}” describes no peripheral: a CMSIS-SVD file is expected.`);
    clear(); db.setNote(x.sha256, 'chip', 0, 'svd', f); v.choose({ svd: s }); limits.push(...s.notes); x.invalidate();
  } else if (a.chip && /^(auto|none)$/i.test(a.chip)) { clear(); v.choose({}); x.invalidate(); } else if (a.chip) {
    const k = known(a.chip); if (v.choice.chip !== k.id) { clear(); db.setNote(x.sha256, 'chip', 0, 'chip', k.id); v.choose({ chip: k.id }); x.invalidate(); }
  }
}
/** The chip or machine of this name, or an error that gives the nearest ones. */
function known(name: string): Chip {
  const k = chipNamed(name) ?? machine(name.toLowerCase()); if (k) return k;
  const w = name.toLowerCase().replace(/[^a-z0-9]/g, ''), all = [...chipNames(), ...machineNames()], near = all.filter((z) => `${z.id} ${z.title}`.toLowerCase().replace(/[^a-z0-9 ]/g, '').includes(w) || (w.length > 4 && z.id.startsWith(w.slice(0, 5))));
  throw new InputError(`No chip called “${name}” in the table${near.length ? `; close to it: ${few(near.map((z) => z.id), 12)}` : ''}. view=chips lists them, svd= takes the description file of any other chip.`);
}

/** Where the names come from, in one line. */
export function chipLine(v: HardwareView, n: Names): string | undefined {
  const m = n.matches[0], ch = v.choice;
  if (n.chip) return `${n.chip.title} (${ch.svd ? 'described by the SVD file given' : ch.chip ? 'chosen' : n.given ? `named by ${n.by ?? 'the image itself'}` : `recognized: ${m.registers} of the ${m.total} addresses used are registers it has${m.misfits === 0 ? ', and its interrupts fit' : m.misfits !== undefined ? `, ${plural(m.misfits, 'interrupt')} out of place` : ''}`})`;
  if (n.machine && n.machineId !== 'cortex-m' && n.machineId !== 'mcs51') return `${n.machine.title} (known from the format)`;
  return n.spec ? `names of the ${n.spec.title} variant, from the processor's specification` : undefined;
}
function chipInfo(v: HardwareView, n: Names): any {
  const top = n.matches[0], line = chipLine(v, n), same = n.chip && !n.given ? n.matches.slice(1).filter((m) => !m.refused && m.registers === top.registers && (m.misfits ?? 0) <= (top.misfits ?? 0)) : [];
  return {
    chip: line ?? (n.machineId === 'cortex-m' ? 'not recognized: only the registers common to every Cortex-M are named' : 'not recognized'),
    ...(same.length ? { fits_as_well: same.map((m) => `${m.id} (${m.title})`) } : {}),
    ...(n.against ? { declared: n.against } : {}),
    ...(!n.chip && n.matches.length ? { closest: n.matches.slice(0, 3).map((m) => `${m.id}: ${m.registers} of ${m.total} addresses${m.refused ? `, refused (${m.refused})` : ''}`) } : {}),
  };
}

const nameFn = (an: Analysis, a: number) => { const f = an.funcs.get(a); return f ? an.display(f) : an.nameOf(a); };
const fnList = (an: Analysis, l: Iterable<number>, n = 4) => few([...l].map((a) => nameFn(an, a)), n);

/** Interrupt table: the slots that have a handler of their own, then what the others do. */
function vectors(p: Program, an: Analysis, n: Names, a: any, f: RegExp | null): { rows: any[]; note: string[]; head?: any } {
  const tb = n.table; if (!tb) return { rows: [], note: [] };
  const seen = new Map<string, number>(), state = { own: 'own handler', default: 'default handler', empty: 'empty', memory: 'in memory, copied there at start-up', outside: 'address the image does not hold' } as const, rows: any[] = [];
  for (const v of tb.vectors) {
    seen.set(v.state, (seen.get(v.state) ?? 0) + 1);
    if (!a.all && v.state !== 'own' && v.state !== 'memory' && v.state !== 'outside') continue;
    const h = v.handler === undefined ? undefined : p.toOff(BigInt(v.handler)), fn = h !== undefined && v.state !== 'outside' && v.state !== 'memory' && p.mapped(h) ? nameFn(an, h) : undefined;
    const r = { number: v.n, interrupt: vectorName(n, v) ?? '', entry: X(v.at), handler: v.handler === undefined ? '' : X(v.handler), function: fn, state: state[v.state], ...(v.alternate ? { table: 'alternate' } : {}) };
    if (!f || f.test(Object.values(r).join(' '))) rows.push(r);
  }
  const dflt = tb.vectors.find((v) => v.state === 'default');
  return { rows, head: { table: `${tb.kind}, at ${X(tb.at)}`, entries: tb.size, states: [...seen].map(([k, q]) => `${q} ${state[k as keyof typeof state]}`).join(', ') }, note: !a.all && (seen.get('default') || seen.get('empty')) ? [`${seen.get('default') ? `${plural(seen.get('default')!, 'interrupt')} left to the default handler${dflt?.handler !== undefined ? ` (${X(dflt.handler)})` : ''}` : ''}${seen.get('default') && seen.get('empty') ? ' and ' : ''}${seen.get('empty') ? `${plural(seen.get('empty')!, 'empty entry', 'empty entries')}` : ''} not listed (all=true)`] : [] };
}

/** Handlers whose address the program gives the processor itself: VBAR, mtvec, IDTR, VTOR… */
const HANDLERS = /^(?:(?:VBAR\w*|vbar_el\d|VBAR_EL\d|HVBAR|MVBAR|[smu]?tvec|IDTR|IVPR|IVOR\d+|BTV|BIV|EBase|VECBASE|EENTRY|TLBRENTRY|LSTAR|CSTAR|STAR|SYSENTER_EIP|VBR|evpc|INTBASE)\b|.*(?:LSTAR|SYSENTER_EIP))/i;
function installed(p: Program, an: Analysis, n: Names | null, s: Scan): any[] {
  const rows: any[] = [], row = (what: string, at: number, fn: number, v?: bigint) => { const h = v === undefined ? undefined : p.toOff(v), known = h !== undefined && p.mapped(h); rows.push({ register: what, handler: v === undefined ? 'computed at run time' : X(v), function: known ? nameFn(an, h) : '', set_by: nameFn(an, fn), at: p.fmt(at) }); };
  for (const z of s.special) if (z.dir === 'write' && HANDLERS.test(z.key)) { const m = /^(0x[0-9a-f]+)/i.exec(z.value ?? ''); row(z.key, z.at, z.fn, m ? BigInt(m[1]) : undefined); }
  if (n) for (const z of s.access) { if (z.how !== 'write') continue; const k = classify(p, n, z); if (k.kind === 'register' && /^VTOR$/.test(k.named.register)) row(cName(p, k.named), z.at, z.fn, z.value); }
  return rows;
}
/** Handlers in one line: the name of the function only when it adds something to the name of the interrupt. */
function handlerList(all: any[]): string {
  const rows = all.filter((z) => z.function && !z.table), rest = new Map<string, string[]>();
  for (const z of all) if (!z.function && !z.table) { const k = z.state === 'own handler' ? 'without a function' : z.state, l = rest.get(k) ?? []; l.push(z.interrupt || `number ${z.number}`); rest.set(k, l); }
  const alt = all.filter((z) => z.table), tail = [...rest].map(([k, l]) => `${few(l, 6)} (${k})`); if (alt.length) tail.push(`${plural(alt.length, 'handler')} in the alternate table`);
  const l = rows.map((z) => { const i = z.interrupt || `number ${z.number}`, w = i.replace(/\(.*?\)/g, '').trim().replace(/[^A-Za-z0-9]+/g, '_'); return z.function ? (z.function.toLowerCase().startsWith(w.toLowerCase()) ? i : `${i} → ${z.function}`) : `${i} → ${z.handler} (${z.state})`; });
  return [few(l, 100), ...tail].filter(Boolean).join('; ') || 'none of its own';
}
/** Reads that only prepare the write or the test that follows: the statement already says it. */
function quiet(l: Access[]): Set<Access> {
  const busy = new Set(l.filter((a) => a.how === 'test' || a.change).map((a) => `${a.fn}:${a.space}:${a.addr}`));
  return new Set(l.filter((a) => a.how === 'read' && busy.has(`${a.fn}:${a.space}:${a.addr}`)));
}
function accessRow(p: Program, an: Analysis, n: Names, a: Access, name?: string): any {
  const c = classify(p, n, a), q = c.kind === 'register' ? c.named : null, nm = name ?? (q ? cName(p, q) : `[${a.space && a.space !== 'ram' && a.space !== 'RAM' ? `${a.space}:` : ''}${X(a.addr)}]`), w = q ? wording(p, n, q, a) : '';
  return { address: p.fmt(a.at), function: nameFn(an, a.fn), does: statement(p, nm, a), bits: w.replace(/^tests /, ''), ...(a.via?.length ? { address_given_by: few(a.via.map((z) => { const g = an.containing(z); return g ? an.display(g) : p.fmt(z); }).filter((z, i, l) => l.indexOf(z) === i), 3) } : {}) };
}
/** One register: where it is, its bits, and everything the program does to it. */
function oneRegister(p: Program, an: Analysis, v: HardwareView, n: Names, r: Found, a: any): { data: any; limits: string[] } {
  const s = v.scan({ budget: a.seconds * 1000 }), main = an.sleigh?.codeSpace.name ?? 'ram', l = s.access.filter((z) => (z.space === r.space || (!r.space && z.space === main)) && z.addr >= r.addr && z.addr < r.addr + BigInt(r.register.size)), hide = a.all ? new Set<Access>() : quiet(l), rows = l.filter((z) => !hide.has(z)).sort((y, z) => y.at - z.at), { items, more } = page(rows, a);
  return {
    data: { register: r.name, address: X(r.addr), size: `${r.register.size * 8} bits`, peripheral: `${r.peripheral}${r.title ? ` (${r.title})` : ''} of ${r.chip.title}`, bits: bitList(r.register.fields), uses: items.length ? items.map((z) => accessRow(p, an, n, z)) : 'never used at this fixed address' },
    limits: [...more, ...(hide.size ? [`${plural(hide.size, 'read')} that only prepare a write or a test not listed (all=true)`] : [])],
  };
}

/** Chips of the table, or the contents of one of them. */
function chips(a: any, f: RegExp | null): { data: any; limits: string[]; next?: string[] } {
  if (a.chip && !/^auto$/i.test(a.chip)) {
    const k = known(a.chip);
    if (f) {
      const rows: any[] = []; for (const b of k.peripherals) for (const r of b.registers) if (f.test(`${b.name}->${r.name}`) || f.test(r.name) || r.fields.some((z) => f.test(z.name))) rows.push({ register: `${b.name ? `${b.name}->` : ''}${r.name}`, address: X(b.base + r.off), bits: r.size * 8, fields: bitList(r.fields).join(', ') });
      const { items, more } = page(rows, a); return { data: items.length ? { chip: k.title, registers: items } : `no register of ${k.title} matches`, limits: more };
    }
    const rows = k.peripherals.map((b) => ({ peripheral: b.name, role: role(b.name, k.id) ?? '', address: X(b.base), registers: b.registers.length })), { items, more } = page(rows, a);
    return { data: { chip: `${k.title} (${k.id})`, processor: k.cpu.join(', '), interrupts: k.interrupts.size || undefined, peripherals: items }, limits: more, next: [`hardware view=chips chip=${k.id} filter=<register or bit>`] };
  }
  const rows = [...chipNames().map((z) => ({ chip: z.id, name: z.title, processor: z.cpu.join(' ') })), ...machineNames().map((z) => ({ chip: z.id, name: z.title, processor: `${z.cpu.join(' ')} (machine)` }))].filter((z) => !f || f.test(Object.values(z).join(' '))), { items, more } = page(rows, a);
  return { data: items.length ? items : 'no chip matches', limits: [...more, ...(f ? [] : [`${chipNames().length} chip families and ${machineNames().length} machines in the table; svd= takes the description file of any other chip`])], next: ['hardware view=chips chip=<name>'] };
}

export const hardwareTools: Tool[] = [
  {
    name: 'hardware', group: 'firmware', title: 'Hardware access',
    desc: `What code does to the machine, for any processor. Firmware: the chip is recognized from the addresses the program uses and its interrupt table (${chipNames().length} families: STM32, nRF, SAM, RP2040, ESP32, Kinetis, i.MX RT, AVR, MSP430, PIC, dsPIC, 8051…, also PC, consoles, HCS12; or any CMSIS-SVD file), then every register read, written or tested at a fixed address gets its name and the bits concerned (“RCC->CR |= 0x10000, HSEON=1”), addresses followed through calls. Drivers, kernels, boot code and applications: privileged and system instructions (control registers, MSRs, I/O ports, coprocessors, traps, hypervisor and secure-world calls, interrupt masks, sleep). Views: overview (chip, facts such as flash unlocked, watchdog, debugger check, reset; peripherals with their role), registers, accesses, instructions, vectors (interrupt handlers), chips (the table itself: registers and bits of a chip, even without a file). The names then appear in decompile, disassemble, xrefs and address.`,
    input: {
      target: TARGET, view: t.oneOf(VIEWS, 'view', { def: 'overview' }), func: t.str('only this function', { alias: ['function'] }), at: t.str('one register, by name or address: RCC->CR, PORTB, 0x40023800', { alias: ['register', 'address'] }),
      chip: t.str('use this chip (stm32f407, atmega328p…; remembered for this file; auto: recognize it again)'), svd: t.str('CMSIS-SVD file that describes the chip (remembered for this file)'),
      filter: t.str('regex'), all: t.bool('also what is ordinary: atomics and barriers, reads that prepare a write, unused interrupts, unnamed addresses outside the peripherals', { def: false }), seconds: t.int('time allowed to go through the whole program', { def: 60, min: 1, max: 3600 }),
      offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 100_000 }),
    },
    run: (a, c) => {
      const f = rx(a.filter), limits: string[] = [];
      if (a.view === 'chips') return chips(a, f);
      const x = c.target(), p = x.program, an = x.analysis, v = hardwareView(an), firmware = bare(p);
      if (a.chip || a.svd) choose(c, x, v, a, limits);
      const one: Func | undefined = a.func ? x.func(a.func) : undefined, only = one ? one.addr : undefined;
      let s: Scan, n: Names | null;
      const progress = (d: number, q: number) => c.progress(d, q, 'functions examined');
      if (one) { n = v.names(); s = { ...scanHardware(p, an, { funcs: [one], mmio: firmware, budget: a.seconds * 1000, signal: c.signal }), access: firmware ? v.access(one) : [] }; } else { s = v.scan({ budget: a.seconds * 1000, signal: c.signal, progress }); n = v.names(); }
      if (s.stopped) limits.push(`time allowed reached: ${s.examined} of ${plural(s.total, 'function')} examined (raise “seconds”)`);
      if (c.signal.aborted) limits.push('stopped on request');
      // the interrupt table holds addresses, not code: its entries are as far apart as its closest two vectors
      const t = n?.table, gaps = t ? t.vectors.slice(1).map((x, i) => x.at - t.vectors[i].at).filter((d) => d > 0) : [], entry = gaps.length ? Math.min(...gaps) : 4;
      const cov = an.coverage(t ? [[t.at, t.at + t.size * entry]] : []); if (firmware && !one && cov.percent < 70) limits.push(`${cov.percent.toFixed(0)}% of the bytes that can be code belong to a function found: what lies outside is not examined`);

      if (a.at !== undefined) {
        if (!firmware || !n) throw new InputError('Fixed addresses have no meaning here: this program runs under an operating system, which chooses where the devices are.');
        const q = String(a.at).trim(), num = /^0x[0-9a-f]+$/i.test(q) ? BigInt(q) : null;
        let l: Found[] = num === null ? find(v, q) : [];
        if (num !== null) { const hit = s.access.find((z) => z.addr === num), space = hit?.space ?? (/^avr/.test(p.arch.lang) ? 'mem' : an.sleigh?.codeSpace.name ?? 'ram'), k = classify(p, n, { space, addr: num, size: 0 }), g = k.kind === 'register' ? find(v, cName(p, k.named)) : []; l = g.length ? g : []; if (!l.length) { const uses = s.access.filter((z) => z.addr === num); return { data: { address: X(num), name: k.kind === 'register' ? cName(p, k.named) : near(n, num) ?? 'nothing described here', uses: uses.length ? uses.map((z) => accessRow(p, an, n!, z)) : 'never used at this fixed address' }, limits, next: ['hardware view=registers'] }; } }
        if (!l.length) throw new InputError(`No register called “${q}”${n.chip ? ` on ${n.chip.title}` : ': the chip is not recognized (chip= or svd=)'}.`);
        const r = l.map((z) => oneRegister(p, an, v, n!, z, a)); for (const z of r) limits.push(...z.limits);
        return { data: r.length === 1 ? r[0].data : r.map((z) => z.data), limits, next: ['decompile', 'hardware view=accesses'] };
      }

      const special = s.special.filter((z) => (a.all || !z.minor) && (only === undefined || z.fn === only)), minor = s.special.length - s.special.filter((z) => !z.minor).length;
      const access = s.access.filter((z) => only === undefined || z.fn === only);
      const notSearched = firmware ? [] : ['fixed addresses not searched: an application or a driver gets its devices from the operating system, at addresses that change'];
      switch (a.view as (typeof VIEWS)[number]) {
        case 'instructions': {
          const says = (z: Special) => { const e = z.dir === 'read' ? '' : effect(z); return e === z.key || e === `${z.key} written` || e === `${z.key} = ${z.value}` ? '' : e; };
          const rows = special.sort((y, z) => y.at - z.at).map((z) => ({ address: p.fmt(z.at), function: nameFn(an, z.fn), kind: z.kind, what: z.key, access: z.dir === 'use' ? '' : z.dir, value: z.value ?? '', effect: says(z) })).filter((z) => !f || f.test(Object.values(z).join(' '))), { items, more } = page(rows, a);
          return { data: items.length ? items : 'no privileged or system instruction', limits: [...limits, ...more, ...(minor && !a.all ? [`${plural(minor, 'ordinary instruction')} (barriers, atomics, cache hints, plain system calls) not listed (all=true)`] : [])], next: items.length ? ['decompile', 'disassemble'] : [] };
        }
        case 'vectors': {
          const set = installed(p, an, n, s).filter((z) => !f || f.test(Object.values(z).join(' ')));
          if (!n?.table) return { data: set.length ? { table: 'none found in the image', set_by_the_program: set } : 'no interrupt table recognized', limits: [...limits, ...(set.length ? [] : firmware ? ['the table may be in another file, or its address set at run time by code that is not seen'] : ['the table of an application or a driver belongs to the operating system'])], next: set.length ? ['decompile', 'disassemble'] : [firmware ? 'firmware' : 'hardware view=instructions'] };
          const r = vectors(p, an, n, a, f), { items, more } = page(r.rows, a);
          return { data: { ...r.head, handlers: items.length ? items : 'none', ...(set.length ? { set_by_the_program: set } : {}) }, limits: [...limits, ...more, ...r.note, ...(n.chip ? [] : ['chip not recognized: interrupts are numbered, not named (chip= or svd=)'])], next: ['decompile', 'hardware'] };
        }
        case 'registers': case 'accesses': {
          if (!firmware || !n) return { data: 'not applicable', limits: [...limits, ...notSearched], next: ['hardware view=instructions'] };
          if (a.view === 'accesses') {
            let out = 0;
            const told = access.filter((z) => { const k = classify(p, n!, z).kind; if (a.all || k === 'register') return true; if (k === 'unknown' && hardwareArea(p, n!, z.space, z.addr, z.size)) return true; if (k === 'unknown') out++; return false; }), hide = a.all ? new Set<Access>() : quiet(told);
            const rows = told.filter((z) => !hide.has(z)).sort((y, z) => y.at - z.at).map((z) => accessRow(p, an, n!, z)).filter((z) => !f || f.test(Object.values(z).join(' '))), { items, more } = page(rows, a);
            return { data: items.length ? items : 'no access to a register at a fixed address', limits: [...limits, ...more, ...(hide.size ? [`${plural(hide.size, 'read')} that only prepare a write or a test not listed (all=true)`] : []), ...(out ? [`${plural(out, 'access', 'accesses')} outside the area of the peripherals not listed: probably data read as code (all=true)`] : [])], next: ['decompile', 'hardware at=<register>'] };
          }
          const u = peripherals(p, n, access), by = new Map<string, { per: string; l: Access[]; addr: bigint }>();
          for (const z of access) { const k = classify(p, n, z); if (k.kind !== 'register' || !k.named.place?.register) continue; const nm = cName(p, k.named), e = by.get(nm); if (e) { e.l.push(z); if (z.addr < e.addr) e.addr = z.addr; } else by.set(nm, { per: k.named.peripheral, l: [z], addr: z.addr }); }
          const rows = [...by].sort((y, z) => (y[1].addr < z[1].addr ? -1 : 1)).map(([nm, e]) => {
            const count = (h: string) => e.l.filter((z) => z.how === h).length || '', said = e.l.filter((z) => z.how !== 'read').map((z) => { const q = classify(p, n!, z), w = q.kind === 'register' ? wording(p, n!, q.named, z, 60) : ''; return w || (z.how === 'test' || z.value === undefined ? '' : `= ${X(z.value)}`); }).filter(Boolean);
            return { register: nm, address: X(e.addr), role: role(e.per, n!.machineId) ?? '', read: count('read'), written: count('write'), tested: count('test'), functions: fnList(an, new Set(e.l.map((z) => z.fn)), 3), does: often(said, 4, '; ') };
          }).filter((z) => !f || f.test(Object.values(z).join(' ')));
          const odd = [...u.unknown].filter(([, l]) => a.all || hardwareArea(p, n!, l[0].space, l[0].addr, l[0].size)), { items, more } = page(rows, a);
          return { data: { ...(items.length ? { registers: items } : { registers: 'none' }), ...(odd.length && !f ? { unnamed: odd.slice(0, a.all ? 1000 : 20).map(([, l]) => `${X(l[0].addr)}${near(n!, l[0].addr) ? ` (${near(n!, l[0].addr)})` : ''} in ${fnList(an, new Set(l.map((z) => z.fn)), 2)}`) } : {}) }, limits: [...limits, ...more, ...(odd.length > 20 && !a.all && !f ? [`${odd.length - 20} more unnamed addresses (all=true)`] : []), ...(u.unknown.size > odd.length ? [`${plural(u.unknown.size - odd.length, 'address', 'addresses')} outside the area of the peripherals not listed: probably data read as code (all=true)`] : [])], next: ['hardware at=<register>', 'decompile'] };
        }
        default: {
          const data: any = { processor: p.arch.display };
          if (n) {
            Object.assign(data, chipInfo(v, n));
            if (!one) { const tb = vectors(p, an, n, { all: false }, null); if (tb.head) data.interrupts = { ...tb.head, handlers: handlerList(tb.rows) }; }
          }
          // The same fact in several places: one line each, the places after
          const group = new Map<string, Map<string, string[]>>();
          for (const z of facts(p, an, n, { ...s, special: s.special.filter((y) => only === undefined || y.fn === only), access })) { const g = group.get(z.what) ?? new Map<string, string[]>(), l = g.get(z.detail) ?? []; l.push(`${nameFn(an, z.fn)} (${p.fmt(z.at)})`); g.set(z.detail, l); group.set(z.what, g); }
          if (group.size) data.facts = [...group].map(([what, g]) => ({ fact: what, where: few([...g].map(([d, l]) => `${cutText(d, 90)} in ${few(l, 2)}`), 4) }));
          if (n && firmware) {
            const u = peripherals(p, n, access), rows = u.list.filter((z) => !f || f.test(`${z.name} ${z.role ?? ''}`)), shown = rows.slice(a.offset, a.offset + a.limit);
            data.peripherals = shown.length ? shown.map((z) => ({ peripheral: z.name, role: z.role ?? '', registers: few([...new Set([...z.registers.keys()].map((r) => r.replace(/^.*->/, '').replace(/\..*$/, '')))], 8), functions: z.functions.size, main: fnList(an, z.functions, 3) })) : 'none at a fixed address';
            if (rows.length > shown.length) limits.push(`${plural(rows.length, 'peripheral')} in all, ${shown.length} shown (offset/limit)`);
            const odd = [...u.unknown.values()].filter((l) => hardwareArea(p, n!, l[0].space, l[0].addr, l[0].size)); if (odd.length) data.unnamed_addresses = `${odd.length} in the area of the peripherals: ${few(odd.slice(0, 8).map((l) => X(l[0].addr)), 8)} (view=registers)`;
            if (u.unknown.size > odd.length) limits.push(`${plural(u.unknown.size - odd.length, 'address', 'addresses')} outside the area of the peripherals left out: probably data read as code`);
          }
          const kinds = new Map<string, Special[]>(); for (const z of special) { const l = kinds.get(z.kind); if (l) l.push(z); else kinds.set(z.kind, [z]); }
          if (kinds.size) data.instructions = [...kinds].sort((y, z) => z[1].length - y[1].length).map(([k, l]) => ({ kind: k, count: l.length, what: often(l.map((z) => z.key), 6), functions: fnList(an, new Set(l.map((z) => z.fn)), 3) }));
          else data.instructions = 'no privileged or system instruction';
          const asked = firmware ? [] : throughSystem(p, an).filter((z) => only === undefined || z.from.has(only)).filter((z) => !f || f.test(`${z.what} ${[...z.names.keys()].join(' ')}`));
          if (asked.length) data.through_the_system = asked.map((z) => ({ what: z.what, functions: few([...z.names].sort((y, w) => w[1] - y[1]).map(([k, q]) => (q > 1 ? `${k} ×${q}` : k)), 6), called_from: z.from.size ? fnList(an, z.from, 3) : 'no direct call seen' }));
          if (minor && !a.all) limits.push(`${plural(minor, 'ordinary instruction')} (barriers, atomics, cache hints, plain system calls) not counted (all=true)`);
          limits.push(...notSearched);
          if (firmware) limits.push('only addresses known from the code are seen: one read from a table or computed at run time is not');
          if (n?.chip && !v.choice.chip && !v.choice.svd) limits.push('the chip is a family: the exact part number is not written in the code');
          if (n && !n.chip && firmware && !n.spec && n.machineId !== 'pc') limits.push('chip not recognized: chip= or svd= gives the missing names');
          return { data, limits, next: [...(n && firmware ? ['hardware view=registers'] : []), ...(special.length ? ['hardware view=instructions'] : []), ...(n?.table ? ['hardware view=vectors'] : []), ...(asked.length ? ['call_args'] : []), 'decompile'] };
        }
      }
    },
  },
];
