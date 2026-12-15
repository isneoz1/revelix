// Python code objects found without their interpreter version (marshal in a Keras Lambda layer, code rebuilt by
// cloudpickle or dill): the version is deduced from the bytecode itself, then the code is decompiled.
import { disasm, disText, isCode, parseMarshal, pyTables, PyBytes, PyTuple, PySet, PyFloat, type PyCode } from './pyc.ts';
import { decompileCode } from './pydecompile.ts';

/** Number of instructions that make no sense for the version carried by `c`: unknown opcode, index out of a table, jump outside. */
export function nonsense(c: PyCode, depth = 0): number {
  let bad = 0;
  try {
    const l = disasm(c), at = new Set(l.flatMap((i) => [i.off, i.start])), V = pyTables().versions[c.ver];
    if (!l.length) return 50;
    for (const i of l) {
      if (/^OP_\d+$/.test(i.op)) bad += 3;
      else if (i.target !== undefined) { if (!at.has(i.target) && i.target !== c.code.length) bad++; }
      else if (V.const.includes(i.code) && i.op !== 'LOAD_SMALL_INT' && i.op !== 'KW_NAMES' && i.arg >= c.consts.length) bad++;
      else if (V.name.includes(i.code) && i.val === undefined) bad++;
      else if (V.local.includes(i.code) && i.val === undefined) bad++;
    }
    if (!/^(RETURN_VALUE|RETURN_CONST|RAISE_VARARGS|RERAISE|JUMP\w*|POP_JUMP\w*|END_FINALLY|INSTRUMENTED\w*)$/.test(l[l.length - 1].op)) bad += 2;
  } catch { return 1000; }
  if (depth < 20) for (const k of c.consts) if (isCode(k)) bad += nonsense(k, depth + 1);
  return bad;
}
/** The most plausible of several readings of the same code: fewest impossible instructions, then best decompilation. */
export function bestCode(build: (ver: string) => PyCode | null, versions: string[]): { ver: string; code: PyCode; source: string; failed: number } | null {
  const l: { ver: string; code: PyCode; bad: number }[] = [];
  for (const v of versions) { try { const c = build(v); if (c) { const bad = nonsense(c); if (bad < 1000) l.push({ ver: v, code: c, bad }); } } catch { /* not this version */ } }
  if (!l.length) return null;
  const min = Math.min(...l.map((x) => x.bad));
  let best: { ver: string; code: PyCode; source: string; failed: number } | null = null;
  for (const x of l.filter((q) => q.bad === min)) {
    let source = '', failed = 1e9;
    try { const r = decompileCode(x.code); source = r.source; failed = r.stats.failed.length; } catch { source = disText(x.code); }
    if (!best || failed < best.failed) best = { ver: x.ver, code: x.code, source, failed };
    if (!failed) break;
  }
  return best;
}
/** Every version whose bytecode is known, the most common first. */
export const allVersions = (): string[] => { const v = Object.keys(pyTables().versions); return ['3.10', '3.11', '3.12', '3.9', '3.8', '3.7', '3.13', '3.14', '3.6', ...v].filter((x, i, a) => v.includes(x) && a.indexOf(x) === i); };
/** Marshalled code of an unknown version: its version and its source. */
export function marshalSource(b: Buffer): { ver: string; source: string; code: PyCode } | null {
  return bestCode((v) => { const c = parseMarshal(b, v); return isCode(c) ? c : null; }, allVersions());
}

/** Constant of a code object in the form used by the decompiler. */
export interface RawCode { argcount: number; posonly: number; kwonly: number; nlocals: number; stack: number; flags: number; code: Buffer; consts: any[]; names: string[]; varnames: string[]; filename: string; name: string; qualname?: string; line: number; lnotab: Buffer; exc?: Buffer; freevars: string[]; cellvars: string[] }
export const CONST = { bytes: (b: Buffer) => new PyBytes(b), tuple: (l: any[]) => new PyTuple(l), set: (l: any[]) => new PySet(l, true), float: (v: number) => new PyFloat(v) };
/** Code object rebuilt from the arguments of types.CodeType; nested codes are given as RawCode in the constants. */
export function rawSource(r: RawCode, shape: '2' | '3.0' | '3.8' | '3.11'): { ver: string; source: string; code: PyCode } | null {
  const fam = allVersions().filter((v) => { const [M, m] = v.split('.').map(Number); return shape === '2' ? M === 2 : M === 3 && (shape === '3.0' ? m <= 7 : shape === '3.8' ? m >= 8 && m <= 10 : m >= 11); });
  const make = (x: RawCode, ver: string): PyCode => {
    const c: PyCode = { kind: 'code', argcount: x.argcount, posonly: x.posonly, kwonly: x.kwonly, nlocals: x.nlocals, stack: x.stack, flags: x.flags, code: x.code, consts: x.consts.map((k) => (k && typeof k === 'object' && 'argcount' in k && !isCode(k) ? make(k, ver) : k)), names: x.names, varnames: x.varnames, freevars: x.freevars, cellvars: x.cellvars, filename: x.filename, name: x.name, qualname: x.qualname ?? x.name, line: x.line, lnotab: x.lnotab, exc: x.exc, ver };
    if (shape === '3.11') c.localsplus = [...x.varnames, ...x.cellvars.filter((n) => !x.varnames.includes(n)), ...x.freevars];
    return c;
  };
  return bestCode((v) => make(r, v), fam);
}
