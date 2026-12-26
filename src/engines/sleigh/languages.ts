// Index of the embedded SLEIGH languages (taken from the official .ldefs of Ghidra 12.2).
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { parseXml, childrenOf, child, toXml, type XNode } from '../../util/xml.ts';
import { enginesDir } from '../../util/paths.ts';
import { SlaReader, A, E } from './sla.ts';
import { joined, VARIANTS } from './fixriscv.ts';
import { MIPS_VARIANTS, mipsJoined } from './fixmips.ts';
import { SPARC_VARIANTS } from './fixsparc.ts';
import { nativeSpec, readSpec } from './fixspec.ts';

export interface Language {
  id: string; // e.g. x86:LE:64:default
  processor: string;
  endian: 'LE' | 'BE';
  size: number;
  variant: string;
  sla: string;
  pspec: string;
  description: string;
  deprecated: boolean;
  compilers: { id: string; name: string; spec: string }[];
  /** A variant made here of a language of the list: the additional instructions it reads (fixriscv.ts, fixmips.ts). */
  sets?: string[];
}

let cache: Map<string, Language> | undefined;
export function languages(): Map<string, Language> {
  if (cache) return cache;
  cache = new Map();
  const dir = join(enginesDir(), 'sleigh');
  for (const f of readdirSync(dir)) {
    if (!f.endsWith('.ldefs')) continue;
    const root = parseXml(readFileSync(join(dir, f), 'utf8'));
    for (const l of childrenOf(root, 'language')) {
      if (!existsSync(join(dir, l.attrs.slafile ?? ''))) continue;
      cache.set(l.attrs.id, {
        id: l.attrs.id, processor: l.attrs.processor, endian: l.attrs.endian === 'big' ? 'BE' : 'LE', size: Number(l.attrs.size),
        variant: l.attrs.variant, sla: l.attrs.slafile, pspec: l.attrs.processorspec, deprecated: l.attrs.deprecated === 'true',
        description: child(l, 'description')?.text.trim() ?? '',
        compilers: childrenOf(l, 'compiler').map((c) => ({ id: c.attrs.id, name: c.attrs.name, spec: c.attrs.spec })),
      });
    }
  }
  // MIPS with registers of 64 bits and addresses of 32: the embedded ABI of 64 bits (PlayStation 2), which counts the numbers apart
  for (const l of cache.values()) if (/^MIPS:.*32(?:R6)?addr$/.test(l.id)) l.compilers.push({ id: 'eabi64', name: 'EABI, registers of 64 bits', spec: 'mips64_32_n32.cspec#eabi' });
  // The same grammar with the instructions of a maker or of an extension in place of others
  for (const [id, v] of [...Object.entries(VARIANTS).map(([id, v]) => [id, { ...v, of: id.replace(/:[^:]+$/, ':default') }] as const), ...Object.entries(MIPS_VARIANTS), ...Object.entries(SPARC_VARIANTS)]) { const of = cache.get(v.of); if (of) cache.set(id, { ...of, id, variant: id.slice(id.lastIndexOf(':') + 1), description: v.name, sets: v.sets }); }
  // The PSP: the embedded ABI, with numbers of 32 bits only
  const psp = cache.get('MIPS:LE:32:Allegrex'); if (psp) psp.compilers = [{ id: 'eabi', name: 'EABI, floating-point numbers of 32 bits', spec: 'mips32_eabi.cspec#single' }, ...psp.compilers.filter((c) => c.id !== 'eabi')];
  return cache;
}

export function language(id: string): Language {
  let l = languages().get(id);
  // several sets of a RISC-V at once, micro-MIPS with registers of 64 bits: not in the list, made on request
  if (!l) { const v = joined(id) ?? mipsJoined(id), of = v && cache!.get(v.of); if (v && of) cache!.set(id, l = { ...of, id, variant: v.variant, description: v.name, sets: v.sets }); }
  if (!l) throw new Error(`Unknown SLEIGH language: ${id}. Use “opsis languages” for the list.`);
  return l;
}

const PENTRY_OK = new Set(['minsize', 'maxsize', 'size', 'align', 'metatype', 'extension']);
/** Adapts a 12.2 spec to what the embedded decompiler (10.5) understands. */
function downgradeSpec(n: XNode): XNode | null {
  if (n.name === 'rule' || n.name === 'internal_storage' || n.name === 'default_memory_blocks') return null;
  const attrs: Record<string, string> = { ...n.attrs };
  if (n.name === 'pentry') {
    if (attrs.storage === 'hiddenret') return null;
    if (attrs.storage === 'float') attrs.metatype = 'float';
    for (const k of Object.keys(attrs)) if (!PENTRY_OK.has(k)) delete attrs[k];
  }
  let children = n.children.map(downgradeSpec).filter((x): x is XNode => !!x);
  if (n.name === 'group' || n.name === 'output') {
    // The 10.5 engine requires distinct <pentry> per size or type and forbids joins in a group.
    const kept: XNode[] = [];
    for (const c of children) {
      if (c.name !== 'pentry') { kept.push(c); continue; }
      if (n.name === 'group' && c.children.some((x) => x.attrs.space === 'join')) continue;
      const lo = Number(c.attrs.minsize), hi = Number(c.attrs.maxsize), ty = c.attrs.metatype ?? '';
      if (kept.some((k) => k.name === 'pentry' && (k.attrs.metatype ?? '') === ty && !(Number(k.attrs.minsize) > hi || lo > Number(k.attrs.maxsize)))) continue;
      kept.push(c);
    }
    if (n.name === 'group') {
      if (!kept.length) return null;
      if (kept.length === 1 && !attrs.single) return kept[0]; delete attrs.single;
    }
    // Typed entries (floats) must precede the general entries.
    children = [...kept.filter((k) => k.attrs.metatype), ...kept.filter((k) => !k.attrs.metatype)];
  }
  return { ...n, attrs, children };
}

const regCache = new Map<string, Set<string>>();
/** Names of the registers declared by a .sla (without loading the whole grammar). */
export function registerNames(sla: string): Set<string> {
  let set = regCache.get(sla);
  if (set) return set;
  set = new Set();
  const r = new SlaReader(readFileSync(join(enginesDir(), 'sleigh', sla)));
  r.open(); r.attrs(); r.skip(); r.skip(); // sleigh, sourcefiles, spaces
  r.open(); r.attrs(); // symbol_table
  for (let e = r.peek(); e; e = r.peek()) {
    if (e !== E.SCOPE && !HEADS.has(e)) break;
    r.open();
    const a = r.attrs();
    if (e === E.VARNODE_SYM_HEAD) set.add(a[A.NAME]);
    r.close();
  }
  regCache.set(sla, set);
  return set;
}
const HEADS = new Set<number>(Object.entries(E).filter(([k]) => k.endsWith('_HEAD')).map(([, v]) => v));

/** Removes the registers that the .sla does not know (different 10.5 / 12.2 versions). */
function dropUnknownRegisters(n: XNode, known: Set<string>): XNode | null {
  if (n.name === 'register' && n.attrs.name && !known.has(n.attrs.name)) return null;
  const children = n.children.map((c) => dropUnknownRegisters(c, known)).filter((x): x is XNode => !!x);
  if (n.name === 'pentry' && n.children.length && !children.length) return null;
  return { ...n, children };
}

/** Content of a .pspec/.cspec compatible with the embedded decompiler; “plain”: without the register names of one chip, given otherwise. */
export function engineSpec(file: string, sla: string, plain = false): Buffer {
  let root = parseXml(readSpec(file, true));
  if (!nativeSpec(file)) root = downgradeSpec(root)!;
  let out = toXml(dropUnknownRegisters(root, registerNames(sla))!);
  if (plain && /\.pspec$/.test(file)) out = out.replace(/<symbol\b[^>]*?(?:\/>|>\s*<\/symbol>)/g, (m) => (/entry="true"|code_ptr/.test(m) ? m : ''));

  // RISC-V: the control registers are numbered from 0; if named, they would make small constants look like pointers.
  if (/^RV(32|64)\.pspec$/.test(file)) out = out.replace(/<symbol\b[^>]*address="csreg:[^>]*?(?:\/>|>\s*<\/symbol>)/g, '');
  return Buffer.from(out);
}

const spCache = new Map<string, string | undefined>();
/** Stack register of a language, according to its compiler specification. */
export function stackRegister(id: string, compiler: string): string | undefined {
  const k = `${id}|${compiler}`;
  if (!spCache.has(k)) { let r: string | undefined; try { const l = language(id), c = l.compilers.find((x) => x.id === compiler) ?? l.compilers[0]; r = readSpec(c.spec).match(/<stackpointer\s[^>]*register="([^"]+)"/)?.[1]; } catch { /* missing specification */ } spCache.set(k, r); }
  return spCache.get(k);
}

const segCache = new Map<string, Segments | null>();
/** How a processor joins a segment and an offset: the specification describes the operation the grammar calls. */
export interface Segments { op: string; /** Bits by which the segment is shifted. */ shift: number; /** Joined by an exclusive or (paged HCS12). */ xor: boolean }
export function segmentRule(id: string): Segments | null {
  if (!segCache.has(id)) {
    let r: Segments | null = null;
    try {
      const s = readFileSync(join(enginesDir(), 'sleigh', language(id).pspec), 'utf8').match(/<segmentop\s[^>]*userop="([^"]+)"[\s\S]*?res\s*=\s*([^;]+);/);
      if (s) r = { op: s[1], shift: Number(s[2].match(/<<\s*(\d+)/)?.[1] ?? 0), xor: s[2].includes('^') };
    } catch { /* missing specification */ }
    segCache.set(id, r);
  }
  return segCache.get(id)!;
}

const unCache = new Map<string, string[]>();
/** Registers preserved by a call, according to the compiler specification. */
export function keptRegisters(id: string, compiler: string): string[] {
  const k = `${id}|${compiler}`;
  let r = unCache.get(k);
  if (!r) {
    r = [];
    try { const l = language(id), c = l.compilers.find((x) => x.id === compiler) ?? l.compilers[0], x = readSpec(c.spec), d = x.match(/<default_proto>[\s\S]*?<\/default_proto>/)?.[0] ?? x; r = [...(d.match(/<unaffected>([\s\S]*?)<\/unaffected>/)?.[1] ?? '').matchAll(/<register\s+name="([^"]+)"/g)].map((m) => m[1]); } catch { /* unreadable specification */ }
    unCache.set(k, r);
  }
  return r;
}

/** Minimal language definition for a single language/compiler pair. */
export const engineArchId = (l: Language) => `REA:${l.endian}:${l.size}:lang:c`;
export function minimalLdefs(l: Language): Buffer {
  return Buffer.from(
    `<language_definitions><language processor="REA" endian="${l.endian === 'BE' ? 'big' : 'little'}" size="${l.size}" variant="lang" version="1.0" slafile="lang.sla" processorspec="lang.pspec" id="REA:${l.endian}:${l.size}:lang"><description>${l.processor}</description><compiler name="c" spec="lang.cspec" id="c"/></language></language_definitions>`,
  );
}
