// OCaml bytecode: ocamlrun executables (CODE, PRIM, DLLS… sections located by the “Caml1999X” trailer)
// and .cmo objects; disassembly of the ZINC machine instruction set (runtime/caml/instruct.h).

/** Operands: n = integer, o = offset relative to the operand word, p = C primitive, plus special forms. */
const OPS: [string, string][] = [
  ...[0, 1, 2, 3, 4, 5, 6, 7].map((k) => [`ACC${k}`, ''] as [string, string]), ['ACC', 'n'], ['PUSH', ''],
  ...[0, 1, 2, 3, 4, 5, 6, 7].map((k) => [`PUSHACC${k}`, ''] as [string, string]), ['PUSHACC', 'n'], ['POP', 'n'], ['ASSIGN', 'n'],
  ['ENVACC1', ''], ['ENVACC2', ''], ['ENVACC3', ''], ['ENVACC4', ''], ['ENVACC', 'n'],
  ['PUSHENVACC1', ''], ['PUSHENVACC2', ''], ['PUSHENVACC3', ''], ['PUSHENVACC4', ''], ['PUSHENVACC', 'n'],
  ['PUSH_RETADDR', 'o'], ['APPLY', 'n'], ['APPLY1', ''], ['APPLY2', ''], ['APPLY3', ''],
  ['APPTERM', 'nn'], ['APPTERM1', 'n'], ['APPTERM2', 'n'], ['APPTERM3', 'n'], ['RETURN', 'n'], ['RESTART', ''], ['GRAB', 'n'],
  ['CLOSURE', 'no'], ['CLOSUREREC', 'rec'],
  ['OFFSETCLOSUREM2', ''], ['OFFSETCLOSURE0', ''], ['OFFSETCLOSURE2', ''], ['OFFSETCLOSURE', 'n'],
  ['PUSHOFFSETCLOSUREM2', ''], ['PUSHOFFSETCLOSURE0', ''], ['PUSHOFFSETCLOSURE2', ''], ['PUSHOFFSETCLOSURE', 'n'],
  ['GETGLOBAL', 'g'], ['PUSHGETGLOBAL', 'g'], ['GETGLOBALFIELD', 'gn'], ['PUSHGETGLOBALFIELD', 'gn'], ['SETGLOBAL', 'g'],
  ['ATOM0', ''], ['ATOM', 'n'], ['PUSHATOM0', ''], ['PUSHATOM', 'n'],
  ['MAKEBLOCK', 'nn'], ['MAKEBLOCK1', 'n'], ['MAKEBLOCK2', 'n'], ['MAKEBLOCK3', 'n'], ['MAKEFLOATBLOCK', 'n'],
  ['GETFIELD0', ''], ['GETFIELD1', ''], ['GETFIELD2', ''], ['GETFIELD3', ''], ['GETFIELD', 'n'], ['GETFLOATFIELD', 'n'],
  ['SETFIELD0', ''], ['SETFIELD1', ''], ['SETFIELD2', ''], ['SETFIELD3', ''], ['SETFIELD', 'n'], ['SETFLOATFIELD', 'n'],
  ['VECTLENGTH', ''], ['GETVECTITEM', ''], ['SETVECTITEM', ''], ['GETBYTESCHAR', ''], ['SETBYTESCHAR', ''],
  ['BRANCH', 'o'], ['BRANCHIF', 'o'], ['BRANCHIFNOT', 'o'], ['SWITCH', 'sw'], ['BOOLNOT', ''],
  ['PUSHTRAP', 'o'], ['POPTRAP', ''], ['RAISE', ''], ['CHECK_SIGNALS', ''],
  ['C_CALL1', 'p'], ['C_CALL2', 'p'], ['C_CALL3', 'p'], ['C_CALL4', 'p'], ['C_CALL5', 'p'], ['C_CALLN', 'np'],
  ['CONST0', ''], ['CONST1', ''], ['CONST2', ''], ['CONST3', ''], ['CONSTINT', 'n'],
  ['PUSHCONST0', ''], ['PUSHCONST1', ''], ['PUSHCONST2', ''], ['PUSHCONST3', ''], ['PUSHCONSTINT', 'n'],
  ['NEGINT', ''], ['ADDINT', ''], ['SUBINT', ''], ['MULINT', ''], ['DIVINT', ''], ['MODINT', ''],
  ['ANDINT', ''], ['ORINT', ''], ['XORINT', ''], ['LSLINT', ''], ['LSRINT', ''], ['ASRINT', ''],
  ['EQ', ''], ['NEQ', ''], ['LTINT', ''], ['LEINT', ''], ['GTINT', ''], ['GEINT', ''],
  ['OFFSETINT', 'n'], ['OFFSETREF', 'n'], ['ISINT', ''], ['GETMETHOD', ''],
  ['BEQ', 'no'], ['BNEQ', 'no'], ['BLTINT', 'no'], ['BLEINT', 'no'], ['BGTINT', 'no'], ['BGEINT', 'no'],
  ['ULTINT', ''], ['UGEINT', ''], ['BULTINT', 'no'], ['BUGEINT', 'no'],
  ['GETPUBMET', 'nn'], ['GETDYNMET', ''], ['STOP', ''], ['EVENT', ''], ['BREAK', ''],
  ['RERAISE', ''], ['RAISE_NOTRACE', ''], ['GETSTRINGCHAR', ''],
  // OCaml 5 (effects)
  ['PERFORM', ''], ['RESUME', ''], ['RESUMETERM', 'n'], ['REPERFORMTERM', 'n'],
];
const FLOW_END = new Set(['RETURN', 'APPTERM', 'APPTERM1', 'APPTERM2', 'APPTERM3', 'BRANCH', 'RAISE', 'RERAISE', 'RAISE_NOTRACE', 'STOP', 'SWITCH', 'RESUMETERM', 'REPERFORMTERM']);
const MARSHAL = 0x8495a6be;

export interface OcamlSection { name: string; offset: number; size: number }
export interface OcamlInfo { kind: string; version: string; sections: OcamlSection[]; primitives: string[]; dlls: string[]; dllPaths: string[]; code: [number, number] | null }

const TAIL = /^Caml1999X(\d{3})$/;
/** Bytecode executable: “Caml1999X0nn” trailer preceded by the number of sections. */
export const isOcamlExe = (b: Uint8Array): boolean => b.length >= 32 && TAIL.test(Buffer.from(b.subarray(b.length - 12)).toString('latin1'));

const KINDS: Record<string, string> = { X: 'bytecode executable', O: 'bytecode object (.cmo)', A: 'bytecode library (.cma)', I: 'compiled interface (.cmi)', Y: 'native object (.cmx)', Z: 'native library (.cmxa)', T: 'typed tree (.cmt/.cmti)', B: 'native module (.cmxs)', D: 'shared library (.cmxs)' };

export function ocamlInfo(b: Uint8Array): OcamlInfo {
  const B = Buffer.from(b.buffer, b.byteOffset, b.byteLength);
  if (isOcamlExe(B)) {
    const version = B.toString('latin1', B.length - 3), n = B.readUInt32BE(B.length - 16);
    if (n > 64) throw new RangeError('inconsistent OCaml section table (beyond the limits)');
    const table = B.length - 16 - 8 * n;
    if (table < 0) throw new RangeError('OCaml section table beyond the limits');
    const raw: { name: string; size: number }[] = [];
    for (let i = 0; i < n; i++) raw.push({ name: B.toString('latin1', table + 8 * i, table + 8 * i + 4), size: B.readUInt32BE(table + 8 * i + 4) });
    let pos = table;
    const sections: OcamlSection[] = new Array(n);
    for (let i = n - 1; i >= 0; i--) { pos -= raw[i].size; if (pos < 0) throw new RangeError('OCaml section beyond the limits'); sections[i] = { name: raw[i].name, offset: pos, size: raw[i].size }; }
    const sec = (nm: string) => sections.find((s) => s.name === nm);
    const names = (nm: string) => { const s = sec(nm); return s ? B.toString('latin1', s.offset, s.offset + s.size).split('\0').filter(Boolean) : []; };
    const code = sec('CODE');
    return { kind: KINDS.X, version, sections, primitives: names('PRIM'), dlls: names('DLLS'), dllPaths: names('DLPT'), code: code ? [code.offset, code.offset + code.size] : null };
  }
  const m = B.toString('latin1', 0, 12).match(/^Caml1999([A-Z])(\d{3})$/);
  if (!m) throw new RangeError('neither a valid “Caml1999X” trailer nor a valid “Caml1999” header');
  let code: [number, number] | null = null;
  if (m[1] === 'O' && B.length >= 16) {
    // The code follows the header; the unit description (serialized value) starts at cu_pos
    const cu = B.readUInt32BE(12);
    let end = cu > 16 && cu <= B.length ? cu : B.length;
    for (let q = 16; q + 4 <= end; q += 4) if (B.readUInt32BE(q) === MARSHAL) { end = q; break; }
    code = [16, end - ((end - 16) % 4)];
  }
  return { kind: KINDS[m[1]] ?? `OCaml file (${m[1]})`, version: m[2], sections: [], primitives: [], dlls: [], dllPaths: [], code };
}

export interface OcamlInsn { pc: number; op: string; args: string; ends: boolean }
/** Disassembles little-endian 32-bit words; `pc` is the word index. */
export function ocamlDisasm(b: Uint8Array, start: number, end: number, prims: string[] = [], max = 100_000): { insns: OcamlInsn[]; labels: Set<number>; closures: Set<number>; bad: number } {
  const B = Buffer.from(b.buffer, b.byteOffset, b.byteLength), words = Math.floor((Math.min(end, B.length) - start) / 4);
  const w = (k: number) => (k < words ? B.readInt32LE(start + 4 * k) : 0);
  const insns: OcamlInsn[] = [], labels = new Set<number>(), closures = new Set<number>();
  let bad = 0;
  const prim = (k: number) => prims[k] ?? `prim#${k}`;
  for (let pc = 0; pc < words && insns.length < max;) {
    const at = pc, code = w(pc++);
    const def = OPS[code];
    if (!def) { insns.push({ pc: at, op: '.word', args: `0x${(code >>> 0).toString(16)}`, ends: false }); bad++; continue; }
    const [name, spec] = def;
    let args = '';
    const off = () => { const base = pc, t = base + w(pc++); labels.add(t); return t; };
    switch (spec) {
      case '': break;
      case 'n': args = String(w(pc++)); break;
      case 'nn': { const a = w(pc++), c = w(pc++); args = `${a}, ${c}`; break; }
      case 'o': args = `L${off()}`; break;
      case 'no': { const a = w(pc++); const t = off(); if (name === 'CLOSURE') closures.add(t); args = `${a}, L${t}`; break; }
      case 'g': args = `global ${w(pc++)}`; break;
      case 'gn': { const g = w(pc++), f = w(pc++); args = `global ${g}, ${f}`; break; }
      case 'p': args = prim(w(pc++)); break;
      case 'np': { const a = w(pc++); args = `${a}, ${prim(w(pc++))}`; break; }
      case 'rec': {
        const nf = w(pc++), nv = w(pc++), base = pc;
        if (nf < 1 || nf > 4096) { args = `${nf}, ${nv} (inconsistent)`; bad++; break; }
        const t: number[] = [];
        for (let k = 0; k < nf; k++) { const x = base + w(base + k); t.push(x); labels.add(x); closures.add(x); }
        pc = base + nf;
        args = `${nf}, ${nv}, ${t.map((x) => `L${x}`).join(', ')}`;
        break;
      }
      case 'sw': {
        const sizes = w(pc++) >>> 0, nc = sizes & 0xffff, nb = sizes >>> 16, base = pc;
        if (nc + nb > 65536) { args = `0x${sizes.toString(16)} (inconsistent)`; bad++; break; }
        const t: number[] = [];
        for (let k = 0; k < nc + nb; k++) { const x = base + w(base + k); t.push(x); labels.add(x); }
        pc = base + nc + nb;
        args = `constants [${t.slice(0, nc).map((x) => `L${x}`).join(', ')}] blocks [${t.slice(nc).map((x) => `L${x}`).join(', ')}]`;
        break;
      }
    }
    insns.push({ pc: at, op: name, args, ends: FLOW_END.has(name) });
  }
  return { insns, labels, closures, bad };
}

/** View of the decode tool: header, sections, primitives and start of the disassembly. */
export function ocamlBytecode(b: Uint8Array, rows = 300): any {
  const info = ocamlInfo(b), out: any = { kind: info.kind, version: info.version };
  if (info.sections.length) out.sections = info.sections.map((s) => ({ name: s.name, offset: '0x' + s.offset.toString(16), size: s.size }));
  if (info.dlls.length) out.libraries = info.dlls;
  if (info.dllPaths.length) out.paths = info.dllPaths;
  if (info.primitives.length) { out.primitive_count = info.primitives.length; out.primitives = info.primitives.slice(0, 200); }
  if (!info.code) { out.note = 'No bytecode in this file (interface, typed tree or native object).'; return out; }
  const d = ocamlDisasm(b, info.code[0], info.code[1], info.primitives, Infinity);
  out.code = { words: Math.floor((info.code[1] - info.code[0]) / 4), instructions: d.insns.length, functions: d.closures.size, invalid: d.bad };
  const lines: string[] = [];
  for (const i of d.insns) {
    if (lines.length >= rows) break;
    if (d.closures.has(i.pc)) lines.push(`function L${i.pc}:`);
    else if (d.labels.has(i.pc)) lines.push(`L${i.pc}:`);
    lines.push(`  ${String(i.pc).padStart(6)}  ${i.op}${i.args ? ' ' + i.args : ''}`);
  }
  out.disassembly = lines.join('\n') + (d.insns.length > rows ? `\n… ${d.insns.length - rows} more instructions (limit=N)` : '');
  if (info.kind === KINDS.O) out.note = '.cmo object: the primitives and globals are only fixed at link time (provisional numbers).';
  return out;
}
