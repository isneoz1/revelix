// Index des langages SLEIGH embarqués (tirés des .ldefs officiels de Ghidra 12.2).
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { parseXml, childrenOf, child, toXml, type XNode } from '../../util/xml.ts';
import { enginesDir } from '../../util/paths.ts';
import { SlaReader, A, E } from './sla.ts';

export interface Language {
  id: string; // ex. x86:LE:64:default
  processor: string;
  endian: 'LE' | 'BE';
  size: number;
  variant: string;
  sla: string;
  pspec: string;
  description: string;
  deprecated: boolean;
  compilers: { id: string; name: string; spec: string }[];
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
  return cache;
}

export function language(id: string): Language {
  const l = languages().get(id);
  if (!l) throw new Error(`Langage SLEIGH inconnu : ${id}. Utilisez « revelix languages » pour la liste.`);
  return l;
}

const PENTRY_OK = new Set(['minsize', 'maxsize', 'size', 'align', 'metatype', 'extension']);
/** Adapte une spec 12.2 à ce que comprend le décompilateur embarqué (10.5). */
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
    // Le moteur 10.5 exige des <pentry> distincts par taille ou type et interdit les jointures dans un groupe.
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
      if (kept.length === 1) return kept[0];
    }
    // Les entrées typées (flottants) doivent précéder les entrées générales.
    children = [...kept.filter((k) => k.attrs.metatype), ...kept.filter((k) => !k.attrs.metatype)];
  }
  return { ...n, attrs, children };
}

const regCache = new Map<string, Set<string>>();
/** Noms des registres déclarés par un .sla (sans charger toute la grammaire). */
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

/** Retire les registres que le .sla ne connaît pas (versions 10.5 / 12.2 différentes). */
function dropUnknownRegisters(n: XNode, known: Set<string>): XNode | null {
  if (n.name === 'register' && n.attrs.name && !known.has(n.attrs.name)) return null;
  const children = n.children.map((c) => dropUnknownRegisters(c, known)).filter((x): x is XNode => !!x);
  if (n.name === 'pentry' && n.children.length && !children.length) return null;
  return { ...n, children };
}

/** Contenu d'un .pspec/.cspec compatible avec le décompilateur embarqué. */
export function engineSpec(file: string, sla: string): Buffer {
  const native = join(enginesDir(), 'ghidra', 'specs', file);
  const own = existsSync(native);
  let root = parseXml(readFileSync(own ? native : join(enginesDir(), 'sleigh', file), 'utf8'));
  if (!own) root = downgradeSpec(root)!;
  let out = toXml(dropUnknownRegisters(root, registerNames(sla))!);
  // RISC-V : les registres de contrôle sont numérotés depuis 0 ; nommés, ils feraient passer les petites constantes pour des pointeurs.
  if (/^RV(32|64)\.pspec$/.test(file)) out = out.replace(/<symbol\b[^>]*address="csreg:[^>]*?(?:\/>|>\s*<\/symbol>)/g, '');
  return Buffer.from(out);
}
let csrCache: Map<number, string> | undefined;
/** Noms des registres de contrôle RISC-V. */
export function riscvCsr(n: number): string | undefined {
  if (!csrCache) { csrCache = new Map(); try { for (const m of readFileSync(join(enginesDir(), 'sleigh', 'RV64.pspec'), 'utf8').matchAll(/<symbol\s+name="([^"]+)"\s+address="csreg:0x([0-9a-fA-F]+)"/g)) if (!/h$/.test(m[1]) || !csrCache.has(parseInt(m[2], 16))) csrCache.set(parseInt(m[2], 16), m[1]); } catch { /* spécification absente */ } }
  return csrCache.get(n);
}

const spCache = new Map<string, string | undefined>();
/** Registre de pile d'un langage, d'après sa spécification de compilateur. */
export function stackRegister(id: string, compiler: string): string | undefined {
  const k = `${id}|${compiler}`;
  if (!spCache.has(k)) { let r: string | undefined; try { const l = language(id), c = l.compilers.find((x) => x.id === compiler) ?? l.compilers[0]; r = readFileSync(join(enginesDir(), 'sleigh', c.spec), 'utf8').match(/<stackpointer\s[^>]*register="([^"]+)"/)?.[1]; } catch { /* spécification absente */ } spCache.set(k, r); }
  return spCache.get(k);
}

const unCache = new Map<string, string[]>();
/** Registres conservés par un appel, d'après la spécification du compilateur. */
export function keptRegisters(id: string, compiler: string): string[] {
  const k = `${id}|${compiler}`;
  let r = unCache.get(k);
  if (!r) {
    r = [];
    try { const l = language(id), c = l.compilers.find((x) => x.id === compiler) ?? l.compilers[0], x = readFileSync(join(enginesDir(), 'sleigh', c.spec), 'utf8'), d = x.match(/<default_proto>[\s\S]*?<\/default_proto>/)?.[0] ?? x; r = [...(d.match(/<unaffected>([\s\S]*?)<\/unaffected>/)?.[1] ?? '').matchAll(/<register\s+name="([^"]+)"/g)].map((m) => m[1]); } catch { /* spécification illisible */ }
    unCache.set(k, r);
  }
  return r;
}

/** Définition de langage minimale pour un seul couple langage/compilateur. */
export const engineArchId = (l: Language) => `REA:${l.endian}:${l.size}:lang:c`;
export function minimalLdefs(l: Language): Buffer {
  return Buffer.from(
    `<language_definitions><language processor="REA" endian="${l.endian === 'BE' ? 'big' : 'little'}" size="${l.size}" variant="lang" version="1.0" slafile="lang.sla" processorspec="lang.pspec" id="REA:${l.endian}:${l.size}:lang"><description>${l.processor}</description><compiler name="c" spec="lang.cspec" id="c"/></language></language_definitions>`,
  );
}
