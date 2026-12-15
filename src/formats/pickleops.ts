// Instructions of the Python pickle machine (protocols 0 to 5), read one after the other.
import { plural } from '../util/cut.ts';

/** Shape of the argument: '' none, nl/nl2 one or two text lines, u1…u8/i4 integers, f8 float, s1/s4/s8 counted data, l1/l4 long. */
type Arg = '' | 'nl' | 'nl2' | 'u1' | 'u2' | 'u4' | 'i4' | 'u8' | 'f8' | 's1' | 's4' | 's8' | 'l1' | 'l4';
const OPS: Record<number, [string, Arg]> = {
  0x28: ['MARK', ''], 0x2e: ['STOP', ''], 0x30: ['POP', ''], 0x31: ['POP_MARK', ''], 0x32: ['DUP', ''], 0x46: ['FLOAT', 'nl'], 0x49: ['INT', 'nl'], 0x4a: ['BININT', 'i4'], 0x4b: ['BININT1', 'u1'], 0x4c: ['LONG', 'nl'], 0x4d: ['BININT2', 'u2'], 0x4e: ['NONE', ''], 0x50: ['PERSID', 'nl'], 0x51: ['BINPERSID', ''], 0x52: ['REDUCE', ''], 0x53: ['STRING', 'nl'], 0x54: ['BINSTRING', 's4'], 0x55: ['SHORT_BINSTRING', 's1'], 0x56: ['UNICODE', 'nl'], 0x58: ['BINUNICODE', 's4'], 0x61: ['APPEND', ''], 0x62: ['BUILD', ''], 0x63: ['GLOBAL', 'nl2'], 0x64: ['DICT', ''], 0x7d: ['EMPTY_DICT', ''], 0x65: ['APPENDS', ''], 0x67: ['GET', 'nl'], 0x68: ['BINGET', 'u1'], 0x69: ['INST', 'nl2'], 0x6a: ['LONG_BINGET', 'u4'], 0x6c: ['LIST', ''], 0x5d: ['EMPTY_LIST', ''], 0x6f: ['OBJ', ''], 0x70: ['PUT', 'nl'], 0x71: ['BINPUT', 'u1'], 0x72: ['LONG_BINPUT', 'u4'], 0x73: ['SETITEM', ''], 0x74: ['TUPLE', ''], 0x29: ['EMPTY_TUPLE', ''], 0x75: ['SETITEMS', ''], 0x47: ['BINFLOAT', 'f8'],
  0x80: ['PROTO', 'u1'], 0x81: ['NEWOBJ', ''], 0x82: ['EXT1', 'u1'], 0x83: ['EXT2', 'u2'], 0x84: ['EXT4', 'i4'], 0x85: ['TUPLE1', ''], 0x86: ['TUPLE2', ''], 0x87: ['TUPLE3', ''], 0x88: ['NEWTRUE', ''], 0x89: ['NEWFALSE', ''], 0x8a: ['LONG1', 'l1'], 0x8b: ['LONG4', 'l4'],
  0x42: ['BINBYTES', 's4'], 0x43: ['SHORT_BINBYTES', 's1'],
  0x8c: ['SHORT_BINUNICODE', 's1'], 0x8d: ['BINUNICODE8', 's8'], 0x8e: ['BINBYTES8', 's8'], 0x8f: ['EMPTY_SET', ''], 0x90: ['ADDITEMS', ''], 0x91: ['FROZENSET', ''], 0x92: ['NEWOBJ_EX', ''], 0x93: ['STACK_GLOBAL', ''], 0x94: ['MEMOIZE', ''], 0x95: ['FRAME', 'u8'], 0x96: ['BYTEARRAY8', 's8'], 0x97: ['NEXT_BUFFER', ''], 0x98: ['READONLY_BUFFER', ''],
};
export interface PickleOp { pos: number; op: string; end: number; text?: string; text2?: string; num?: number; big?: bigint; data?: Buffer }

/** The instructions from `start` to STOP. Throws on an unknown byte or a cut file, with the position. */
export function* pickleOps(b: Buffer, start = 0): Generator<PickleOp> {
  let p = start;
  const need = (n: number) => { if (p + n > b.length) throw new Error(`Pickle cut at 0x${p.toString(16)}: ${plural(p + n - b.length, 'byte')} missing`); };
  const line = () => { const e = b.indexOf(10, p); if (e < 0) throw new Error(`Pickle cut at 0x${p.toString(16)}: unfinished line`); const s = b.toString('latin1', p, e); p = e + 1; return s.replace(/\r$/, ''); };
  for (;;) {
    if (p >= b.length) throw new Error(`Pickle cut at 0x${p.toString(16)}: no STOP instruction`);
    const pos = p, d = OPS[b[p]];
    if (!d) throw new Error(`Unknown pickle instruction 0x${b[p].toString(16).padStart(2, '0')} at 0x${p.toString(16)}`);
    p++;
    const r: PickleOp = { pos, op: d[0], end: 0 };
    switch (d[1]) {
      case 'nl': r.text = line(); break;
      case 'nl2': r.text = line(); r.text2 = line(); break;
      case 'u1': need(1); r.num = b[p]; p += 1; break;
      case 'u2': need(2); r.num = b.readUInt16LE(p); p += 2; break;
      case 'u4': need(4); r.num = b.readUInt32LE(p); p += 4; break;
      case 'i4': need(4); r.num = b.readInt32LE(p); p += 4; break;
      case 'u8': need(8); r.num = Number(b.readBigUInt64LE(p)); p += 8; break;
      case 'f8': need(8); r.num = b.readDoubleBE(p); p += 8; break;
      case 's1': case 's4': case 's8': { const w = d[1] === 's1' ? 1 : d[1] === 's4' ? 4 : 8; need(w); const n = w === 1 ? b[p] : w === 4 ? b.readUInt32LE(p) : Number(b.readBigUInt64LE(p)); p += w; need(n); r.data = b.subarray(p, p + n); p += n; break; }
      case 'l1': case 'l4': {
        const w = d[1] === 'l1' ? 1 : 4; need(w); const n = w === 1 ? b[p] : b.readUInt32LE(p); p += w; need(n);
        if (n > 1 << 20) throw new Error(`Integer of ${plural(n, 'byte')} at 0x${pos.toString(16)}: not a plausible pickle`);
        const raw = Buffer.from(b.subarray(p, p + n)).reverse(); let v = n ? BigInt('0x' + raw.toString('hex')) : 0n; if (n && raw[0] & 0x80) v -= 1n << BigInt(n * 8); r.big = v; p += n; break;
      }
    }
    r.end = p;
    yield r;
    if (d[0] === 'STOP') return;
  }
}

