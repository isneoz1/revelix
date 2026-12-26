// Decoder of the compiled SLEIGH v4 format (“packed” .sla) of Ghidra ≥ 11.1.
// Reference format: Ghidra (Apache-2.0), files slaformat.cc / marshal.cc.
import { inflateSync } from 'node:zlib';

export const A = {
  VAL: 2, ID: 3, SPACE: 4, S: 5, OFF: 6, CODE: 7, MASK: 8, INDEX: 9, NONZERO: 10, PIECE: 11, NAME: 12, SCOPE: 13,
  STARTBIT: 14, SIZE: 15, TABLE: 16, CT: 17, MINLEN: 18, BASE: 19, NUMBER: 20, CONTEXT: 21, PARENT: 22, SUBSYM: 23,
  LINE: 24, SOURCE: 25, LENGTH: 26, FIRST: 27, PLUS: 28, SHIFT: 29, ENDBIT: 30, SIGNBIT: 31, ENDBYTE: 32, STARTBYTE: 33,
  VERSION: 34, BIGENDIAN: 35, ALIGN: 36, UNIQBASE: 37, MAXDELAY: 38, UNIQMASK: 39, NUMSECTIONS: 40, DEFAULTSPACE: 41,
  DELAY: 42, WORDSIZE: 43, PHYSICAL: 44, SCOPESIZE: 45, SYMBOLSIZE: 46, VARNODE: 47, LOW: 48, HIGH: 49, FLOW: 50,
  CONTAIN: 51, I: 52, NUMCT: 53, SECTION: 54, LABELS: 55,
} as const;

export const E = {
  CONST_REAL: 1, VARNODE_TPL: 2, CONST_SPACEID: 3, CONST_HANDLE: 4, OP_TPL: 5, MASK_WORD: 6, PAT_BLOCK: 7, PRINT: 8,
  PAIR: 9, CONTEXT_PAT: 10, NULL: 11, OPERAND_EXP: 12, OPERAND_SYM: 13, OPERAND_SYM_HEAD: 14, OPER: 15, DECISION: 16,
  OPPRINT: 17, INSTRUCT_PAT: 18, COMBINE_PAT: 19, CONSTRUCTOR: 20, CONSTRUCT_TPL: 21, SCOPE: 22, VARNODE_SYM: 23,
  VARNODE_SYM_HEAD: 24, USEROP: 25, USEROP_HEAD: 26, TOKENFIELD: 27, VAR: 28, CONTEXTFIELD: 29, HANDLE_TPL: 30,
  CONST_RELATIVE: 31, CONTEXT_OP: 32, SLEIGH: 33, SPACES: 34, SOURCEFILES: 35, SOURCEFILE: 36, SPACE: 37,
  SYMBOL_TABLE: 38, VALUE_SYM: 39, VALUE_SYM_HEAD: 40, CONTEXT_SYM: 41, CONTEXT_SYM_HEAD: 42, END_SYM: 43,
  END_SYM_HEAD: 44, SPACE_OTHER: 45, SPACE_UNIQUE: 46, AND_EXP: 47, DIV_EXP: 48, LSHIFT_EXP: 49, MINUS_EXP: 50,
  MULT_EXP: 51, NOT_EXP: 52, OR_EXP: 53, PLUS_EXP: 54, RSHIFT_EXP: 55, SUB_EXP: 56, XOR_EXP: 57, INTB: 58, END_EXP: 59,
  NEXT2_EXP: 60, START_EXP: 61, EPSILON_SYM: 62, EPSILON_SYM_HEAD: 63, NAME_SYM: 64, NAME_SYM_HEAD: 65, NAMETAB: 66,
  NEXT2_SYM: 67, NEXT2_SYM_HEAD: 68, START_SYM: 69, START_SYM_HEAD: 70, SUBTABLE_SYM: 71, SUBTABLE_SYM_HEAD: 72,
  VALUEMAP_SYM: 73, VALUEMAP_SYM_HEAD: 74, VALUETAB: 75, VARLIST_SYM: 76, VARLIST_SYM_HEAD: 77, OR_PAT: 78, COMMIT: 79,
  CONST_START: 80, CONST_NEXT: 81, CONST_NEXT2: 82, CONST_CURSPACE: 83, CONST_CURSPACE_SIZE: 84, CONST_FLOWREF: 85,
  CONST_FLOWREF_SIZE: 86, CONST_FLOWDEST: 87, CONST_FLOWDEST_SIZE: 88,
} as const;

export const OPCODE_NAMES = [
  'BLANK', 'COPY', 'LOAD', 'STORE', 'BRANCH', 'CBRANCH', 'BRANCHIND', 'CALL', 'CALLIND', 'CALLOTHER', 'RETURN', 'INT_EQUAL',
  'INT_NOTEQUAL', 'INT_SLESS', 'INT_SLESSEQUAL', 'INT_LESS', 'INT_LESSEQUAL', 'INT_ZEXT', 'INT_SEXT', 'INT_ADD', 'INT_SUB',
  'INT_CARRY', 'INT_SCARRY', 'INT_SBORROW', 'INT_2COMP', 'INT_NEGATE', 'INT_XOR', 'INT_AND', 'INT_OR', 'INT_LEFT',
  'INT_RIGHT', 'INT_SRIGHT', 'INT_MULT', 'INT_DIV', 'INT_SDIV', 'INT_REM', 'INT_SREM', 'BOOL_NEGATE', 'BOOL_XOR',
  'BOOL_AND', 'BOOL_OR', 'FLOAT_EQUAL', 'FLOAT_NOTEQUAL', 'FLOAT_LESS', 'FLOAT_LESSEQUAL', 'UNUSED1', 'FLOAT_NAN',
  'FLOAT_ADD', 'FLOAT_DIV', 'FLOAT_MULT', 'FLOAT_SUB', 'FLOAT_NEG', 'FLOAT_ABS', 'FLOAT_SQRT', 'INT2FLOAT', 'FLOAT2FLOAT',
  'TRUNC', 'CEIL', 'FLOOR', 'ROUND', 'BUILD', 'DELAY_SLOT', 'PIECE', 'SUBPIECE', 'CAST', 'LABEL', 'CROSSBUILD', 'SEGMENTOP',
  'CPOOLREF', 'NEW', 'INSERT', 'EXTRACT', 'POPCOUNT', 'LZCOUNT', 'SPULL',
] as const;

export const OP = {
  COPY: 1, LOAD: 2, STORE: 3, BRANCH: 4, CBRANCH: 5, BRANCHIND: 6, CALL: 7, CALLIND: 8, CALLOTHER: 9, RETURN: 10,
  INT_EQUAL: 11, INT_NOTEQUAL: 12, INT_SLESS: 13, INT_SLESSEQUAL: 14, INT_LESS: 15, INT_LESSEQUAL: 16, INT_ZEXT: 17,
  INT_SEXT: 18, INT_ADD: 19, INT_SUB: 20, INT_CARRY: 21, INT_SCARRY: 22, INT_SBORROW: 23, INT_2COMP: 24, INT_NEGATE: 25,
  INT_XOR: 26, INT_AND: 27, INT_OR: 28, INT_LEFT: 29, INT_RIGHT: 30, INT_SRIGHT: 31, INT_MULT: 32, INT_DIV: 33,
  INT_SDIV: 34, INT_REM: 35, INT_SREM: 36, BOOL_NEGATE: 37, BOOL_XOR: 38, BOOL_AND: 39, BOOL_OR: 40, FLOAT_EQUAL: 41,
  FLOAT_NOTEQUAL: 42, FLOAT_LESS: 43, FLOAT_LESSEQUAL: 44, FLOAT_NAN: 46, FLOAT_ADD: 47, FLOAT_DIV: 48, FLOAT_MULT: 49,
  FLOAT_SUB: 50, FLOAT_NEG: 51, FLOAT_ABS: 52, FLOAT_SQRT: 53, INT2FLOAT: 54, FLOAT2FLOAT: 55, TRUNC: 56, CEIL: 57,
  FLOOR: 58, ROUND: 59, BUILD: 60, DELAY_SLOT: 61, PIECE: 62, SUBPIECE: 63, CAST: 64, LABEL: 65, CROSSBUILD: 66,
  SEGMENTOP: 67, CPOOLREF: 68, NEW: 69, INSERT: 70, EXTRACT: 71, POPCOUNT: 72, LZCOUNT: 73, SPULL: 74,
} as const;

/** “packed” token stream. Values > 2^53 are returned as BigInt. */
export class SlaReader {
  buf: Uint8Array;
  pos = 0;
  constructor(file: Uint8Array) {
    if (file[0] !== 0x73 || file[1] !== 0x6c || file[2] !== 0x61) throw new Error('SLA header missing');
    if (file[3] !== 4) throw new Error(`SLA version ${file[3]} not supported (4 expected)`);
    this.buf = inflateSync(file.subarray(4));
  }
  #int(len: number): number | bigint {
    if (len <= 7) {
      let r = 0;
      for (; len > 0; len--) r = r * 128 + (this.buf[this.pos++] & 0x7f);
      return r;
    }
    let r = 0n;
    for (; len > 0; len--) r = (r << 7n) | BigInt(this.buf[this.pos++] & 0x7f);
    return r <= 9007199254740991n ? Number(r) : r;
  }
  /** 0 if the next token is not an element opening. */
  peek(): number {
    const h = this.buf[this.pos];
    if ((h & 0xc0) !== 0x40) return 0;
    return h & 0x20 ? ((h & 0x1f) << 7) | (this.buf[this.pos + 1] & 0x7f) : h & 0x1f;
  }
  open(): number {
    const h = this.buf[this.pos++];
    if ((h & 0xc0) !== 0x40) throw new Error('SLA: element expected');
    return h & 0x20 ? ((h & 0x1f) << 7) | (this.buf[this.pos++] & 0x7f) : h & 0x1f;
  }
  /** Reads all the attributes of the current element. Spaces are returned as indices. */
  attrs(): any[] {
    const out: any[] = [];
    for (;;) {
      const h = this.buf[this.pos];
      if ((h & 0xc0) !== 0xc0) break;
      this.pos++;
      const id = h & 0x20 ? ((h & 0x1f) << 7) | (this.buf[this.pos++] & 0x7f) : h & 0x1f;
      const t = this.buf[this.pos++];
      const code = t >> 4, len = t & 0xf;
      let v: any;
      switch (code) {
        case 1: v = len !== 0; break;
        case 2: case 4: case 5: v = this.#int(len); break;
        case 3: { const x = this.#int(len); v = typeof x === 'bigint' ? -x : -x; break; }
        case 6: v = -1 - len; break;
        case 7: {
          const n = Number(this.#int(len));
          v = Buffer.from(this.buf.buffer, this.buf.byteOffset + this.pos, n).toString('utf8');
          this.pos += n;
          break;
        }
        default: throw new Error(`SLA: unknown attribute type ${code}`);
      }
      out[id] = v;
    }
    return out;
  }
  close(): void {
    const h = this.buf[this.pos++];
    if ((h & 0xc0) !== 0x80) throw new Error('SLA: closing expected');
    if (h & 0x20) this.pos++;
  }
  skip(): void {
    this.open();
    this.attrs();
    while (this.peek()) this.skip();
    this.close();
  }
}

const XML_NAMES: string[] = [];
for (const [k, v] of Object.entries(E)) XML_NAMES[v] = k.toLowerCase();
const HANDLE_SEL = ['space', 'offset', 'size', 'offset_plus'];
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
const hex = (v: number | bigint) => '0x' + v.toString(16);

/** Locations needed to correct the x86 overflow flag. */
export interface OverflowFix { space: string; of: number; shadow: number }
/**
 * Converts a v4 (binary) .sla to the old v3 XML format expected by the
 * embedded Ghidra decompiler. Streaming conversion, without an intermediate tree.
 *
 * x86 fix: the decompiler rule RuleSborrow wrongly reduces sborrow(0, V) to “false”
 * (it is true when V is the signed minimum). Rust compiles its niche tests this way
 * (“xor r,r ; cmp r,[x] ; jno” or “neg ; jo”), whose branches used to disappear.
 * So the overflow is computed a second time through an equivalent formula, in a
 * reserved flag that only the O / NO conditions read.
 */
export function slaToXmlV3(file: Uint8Array, fix?: OverflowFix): Buffer {
  const r = new SlaReader(file);
  const chunks: string[] = [];
  let cur = '';
  let hold = 0;
  const w = (s: string) => { cur += s; if (!hold && !inCc && cur.length > 1 << 16) { chunks.push(cur); cur = ''; } };
  const reg = (off: number) => `<varnode_tpl><const_tpl type="spaceid" name="${fix!.space}"/><const_tpl type="real" val="${hex(off)}"/><const_tpl type="real" val="0x1"/></varnode_tpl>`;
  let uniq = 0, inCc = false;
  const extra = (xml: string): string => {
    if (!xml.includes(reg(fix!.of))) return '';
    const m = xml.match(/^<op_tpl code="([A-Z0-9_]+)">/);
    const vs = xml.match(/<varnode_tpl>.*?<\/varnode_tpl>/g) ?? [];
    if (!m || vs[0] !== reg(fix!.of)) return '';
    if (m[1] !== 'INT_SBORROW' || vs.length !== 3) return `<op_tpl code="COPY">${reg(fix!.shadow)}${reg(fix!.of)}</op_tpl>`;
    const [, a, b] = vs, size = a.match(/<const_tpl[^>]*>/g)![2];
    const t = (k: number) => `<varnode_tpl><const_tpl type="spaceid" name="unique"/><const_tpl type="real" val="${hex(uniq + 0x20 + k * 0x40)}"/>${size}</varnode_tpl>`;
    const zero = `<varnode_tpl><const_tpl type="spaceid" name="const"/><const_tpl type="real" val="0x0"/>${size}</varnode_tpl>`;
    return `<op_tpl code="INT_XOR">${t(0)}${a}${b}</op_tpl><op_tpl code="INT_SUB">${t(1)}${a}${b}</op_tpl><op_tpl code="INT_XOR">${t(2)}${a}${t(1)}</op_tpl><op_tpl code="INT_AND">${t(3)}${t(0)}${t(2)}</op_tpl><op_tpl code="INT_SLESS">${reg(fix!.shadow)}${t(3)}${zero}</op_tpl>`;
  };
  const spaces: string[] = ['const'];
  const symHead: string[] = [];

  const visit = (): void => {
    const id = r.open();
    const a = r.attrs();
    const children = () => { while (r.peek()) visit(); };
    const tag = (attrs: string) => {
      const n = XML_NAMES[id];
      if (r.peek()) { w(`<${n}${attrs}>`); children(); w(`</${n}>`); } else w(`<${n}${attrs}/>`);
    };
    const head = () => ` name="${esc(a[A.NAME])}" id="${hex(a[A.ID])}" scope="${hex(a[A.SCOPE])}"`;
    switch (id) {
      case E.SLEIGH: {
        w(`<sleigh version="3" bigendian="${a[A.BIGENDIAN]}" align="${a[A.ALIGN]}" uniqbase="${hex(fix ? Number(a[A.UNIQBASE]) + 0x1000 : a[A.UNIQBASE])}"`);
        uniq = Number(a[A.UNIQBASE]);
        if (a[A.MAXDELAY]) w(` maxdelay="${hex(a[A.MAXDELAY])}"`);
        if (a[A.UNIQMASK]) w(` uniqmask="${hex(a[A.UNIQMASK])}"`);
        if (a[A.NUMSECTIONS]) w(` numsections="${hex(a[A.NUMSECTIONS])}"`);
        w('>\n'); children(); w('</sleigh>');
        break;
      }
      case E.SOURCEFILES: tag(''); break;
      case E.SOURCEFILE: tag(` name="${esc(a[A.NAME])}" index="${a[A.INDEX]}"`); break;
      case E.SPACES: tag(` defaultspace="${esc(a[A.DEFAULTSPACE])}"`); break;
      case E.SPACE: case E.SPACE_OTHER: case E.SPACE_UNIQUE:
        spaces[a[A.INDEX]] = a[A.NAME];
        tag(` name="${esc(a[A.NAME])}" index="${a[A.INDEX]}" bigendian="${a[A.BIGENDIAN]}" delay="${a[A.DELAY]}" size="${a[A.SIZE]}"` +
          (a[A.WORDSIZE] > 1 ? ` wordsize="${a[A.WORDSIZE]}"` : '') + ` physical="${a[A.PHYSICAL]}"`);
        break;
      case E.SYMBOL_TABLE: tag(` scopesize="${a[A.SCOPESIZE]}" symbolsize="${a[A.SYMBOLSIZE]}"`); w('\n'); break;
      case E.SCOPE: tag(` id="${hex(a[A.ID])}" parent="${hex(a[A.PARENT])}"`); break;
      case E.USEROP_HEAD: case E.EPSILON_SYM_HEAD: case E.VALUE_SYM_HEAD: case E.VALUEMAP_SYM_HEAD: case E.NAME_SYM_HEAD:
      case E.VARNODE_SYM_HEAD: case E.CONTEXT_SYM_HEAD: case E.VARLIST_SYM_HEAD: case E.OPERAND_SYM_HEAD: case E.START_SYM_HEAD:
      case E.END_SYM_HEAD: case E.NEXT2_SYM_HEAD: case E.SUBTABLE_SYM_HEAD:
        symHead[a[A.ID]] = head();
        tag(head()); w('\n');
        break;
      case E.USEROP: tag(`${symHead[a[A.ID]]} index="${a[A.INDEX]}"`); break;
      case E.EPSILON_SYM: case E.VALUE_SYM: case E.VALUEMAP_SYM: case E.NAME_SYM: case E.VARLIST_SYM: case E.START_SYM:
      case E.END_SYM: case E.NEXT2_SYM:
        tag(symHead[a[A.ID]]); w('\n'); break;
      case E.VARNODE_SYM: tag(`${symHead[a[A.ID]]} space="${esc(spaces[a[A.SPACE]])}" offset="${hex(a[A.OFF])}" size="${a[A.SIZE]}"`); w('\n'); break;
      case E.CONTEXT_SYM: tag(`${symHead[a[A.ID]]} varnode="${hex(a[A.VARNODE])}" low="${a[A.LOW]}" high="${a[A.HIGH]}" flow="${a[A.FLOW] ?? false}"`); w('\n'); break;
      case E.OPERAND_SYM:
        tag(symHead[a[A.ID]] + (a[A.SUBSYM] !== undefined ? ` subsym="${hex(a[A.SUBSYM])}"` : '') +
          ` off="${a[A.OFF]}" base="${a[A.BASE]}" minlen="${a[A.MINLEN]}"` + (a[A.CODE] ? ' code="true"' : '') + ` index="${a[A.INDEX]}"`);
        w('\n');
        break;
      case E.SUBTABLE_SYM: inCc = !!fix && / name="cc"/.test(symHead[a[A.ID]]); tag(`${symHead[a[A.ID]]} numct="${a[A.NUMCT]}"`); inCc = false; w('\n'); break;
      case E.CONSTRUCTOR: {
        hold++; const start = cur.length;
        tag(` parent="${hex(a[A.PARENT])}" first="${a[A.FIRST]}" length="${a[A.LENGTH]}" line="${a[A.SOURCE]}:${a[A.LINE]}"`);
        hold--;
        // “halt” described as a jump to itself: what follows runs once an interrupt has come (on x86, only known from the kind of program)
        if (!fix && /<print piece="(?:halt|hlt)"\/>/i.test(cur.slice(start, start + 400))) { const body = cur.slice(start); if (body.split('<op_tpl ').length === 2) cur = cur.slice(0, start) + body.replace(/<op_tpl code="BRANCH">.*?<\/op_tpl>/, ''); }
        if (inCc) { const from = cur.lastIndexOf('<constructor'); const body = cur.slice(from); if (/<print piece="N?O"\/>/.test(body)) cur = cur.slice(0, from) + body.split(reg(fix!.of)).join(reg(fix!.shadow)).split(`<const_tpl type="real" val="${hex(fix!.of)}"/>`).join(`<const_tpl type="real" val="${hex(fix!.shadow)}"/>`); }
        w('\n');
        break;
      }
      case E.OPER: tag(` id="${hex(a[A.ID])}"`); break;
      case E.OPPRINT: tag(` id="${a[A.ID]}"`); break;
      case E.PRINT: tag(` piece="${esc(a[A.PIECE])}"`); break;
      case E.CONTEXT_OP: tag(` i="${a[A.I]}" shift="${a[A.SHIFT]}" mask="${hex(a[A.MASK])}"`); break;
      case E.COMMIT: tag(` id="${hex(a[A.ID])}" num="${a[A.NUMBER]}" mask="${hex(a[A.MASK])}" flow="${a[A.FLOW]}"`); break;
      case E.CONSTRUCT_TPL:
        tag((a[A.SECTION] !== undefined ? ` section="${a[A.SECTION]}"` : '') + (a[A.DELAY] ? ` delay="${a[A.DELAY]}"` : '') + (a[A.LABELS] ? ` labels="${a[A.LABELS]}"` : ''));
        break;
      case E.OP_TPL: { if (!fix) { tag(` code="${OPCODE_NAMES[a[A.CODE]]}"`); break; } hold++; const from = cur.length; tag(` code="${OPCODE_NAMES[a[A.CODE]]}"`); const x = extra(cur.slice(from)); hold--; if (x) w(x); break; }
      case E.CONST_REAL: w(`<const_tpl type="real" val="${hex(a[A.VAL])}"/>`); break;
      case E.CONST_HANDLE:
        w(`<const_tpl type="handle" val="${a[A.VAL]}" s="${HANDLE_SEL[a[A.S]]}"` + (a[A.S] === 3 ? ` plus="${hex(a[A.PLUS])}"` : '') + '/>');
        break;
      case E.CONST_SPACEID: w(`<const_tpl type="spaceid" name="${esc(spaces[a[A.SPACE]])}"/>`); break;
      case E.CONST_RELATIVE: w(`<const_tpl type="relative" val="${hex(a[A.VAL])}"/>`); break;
      case E.CONST_START: w('<const_tpl type="start"/>'); break;
      case E.CONST_NEXT: w('<const_tpl type="next"/>'); break;
      case E.CONST_NEXT2: w('<const_tpl type="next2"/>'); break;
      case E.CONST_CURSPACE: w('<const_tpl type="curspace"/>'); break;
      case E.CONST_CURSPACE_SIZE: w('<const_tpl type="curspace_size"/>'); break;
      case E.CONST_FLOWREF: w('<const_tpl type="flowref"/>'); break;
      case E.CONST_FLOWREF_SIZE: w('<const_tpl type="flowref_size"/>'); break;
      case E.CONST_FLOWDEST: w('<const_tpl type="flowdest"/>'); break;
      case E.CONST_FLOWDEST_SIZE: w('<const_tpl type="flowdest_size"/>'); break;
      case E.DECISION: tag(` number="${a[A.NUMBER]}" context="${a[A.CONTEXT]}" start="${a[A.STARTBIT]}" size="${a[A.SIZE]}"`); break;
      case E.PAIR: tag(` id="${a[A.ID]}"`); break;
      case E.PAT_BLOCK: tag(` offset="${a[A.OFF]}" nonzero="${a[A.NONZERO]}"`); break;
      case E.MASK_WORD: tag(` mask="${hex(a[A.MASK])}" val="${hex(a[A.VAL])}"`); break;
      case E.TOKENFIELD:
        tag(` bigendian="${a[A.BIGENDIAN]}" signbit="${a[A.SIGNBIT]}" bitstart="${a[A.STARTBIT]}" bitend="${a[A.ENDBIT]}" bytestart="${a[A.STARTBYTE]}" byteend="${a[A.ENDBYTE]}" shift="${a[A.SHIFT]}"`);
        break;
      case E.CONTEXTFIELD:
        tag(` signbit="${a[A.SIGNBIT]}" startbit="${a[A.STARTBIT]}" endbit="${a[A.ENDBIT]}" startbyte="${a[A.STARTBYTE]}" endbyte="${a[A.ENDBYTE]}" shift="${a[A.SHIFT]}"`);
        break;
      case E.INTB: tag(` val="${a[A.VAL]}"`); break;
      case E.OPERAND_EXP: tag(` index="${a[A.INDEX]}" table="${hex(a[A.TABLE])}" ct="${hex(a[A.CT])}"`); break;
      case E.NAMETAB: tag(a[A.NAME] !== undefined ? ` name="${esc(a[A.NAME])}"` : ''); break;
      case E.VALUETAB: tag(` val="${a[A.VAL]}"`); break;
      case E.VAR: tag(` id="${hex(a[A.ID])}"`); break;
      default: tag(''); // binary/unary expressions, null, patterns: same name, without attributes
    }
    r.close();
  };
  visit();
  chunks.push(cur);
  return Buffer.from(chunks.join(''), 'utf8');
}
