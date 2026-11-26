// Classes Java : lecture complète du format, bytecode lisible, écriture de fichiers .class.
import { Cursor } from '../util/bin.ts';

const OPS = 'nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 lconst_0 lconst_1 fconst_0 fconst_1 fconst_2 dconst_0 dconst_1 bipush sipush ldc ldc_w ldc2_w iload lload fload dload aload iload_0 iload_1 iload_2 iload_3 lload_0 lload_1 lload_2 lload_3 fload_0 fload_1 fload_2 fload_3 dload_0 dload_1 dload_2 dload_3 aload_0 aload_1 aload_2 aload_3 iaload laload faload daload aaload baload caload saload istore lstore fstore dstore astore istore_0 istore_1 istore_2 istore_3 lstore_0 lstore_1 lstore_2 lstore_3 fstore_0 fstore_1 fstore_2 fstore_3 dstore_0 dstore_1 dstore_2 dstore_3 astore_0 astore_1 astore_2 astore_3 iastore lastore fastore dastore aastore bastore castore sastore pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 dup2_x2 swap iadd ladd fadd dadd isub lsub fsub dsub imul lmul fmul dmul idiv ldiv fdiv ddiv irem lrem frem drem ineg lneg fneg dneg ishl lshl ishr lshr iushr lushr iand land ior lor ixor lxor iinc i2l i2f i2d l2i l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s lcmp fcmpl fcmpg dcmpl dcmpg ifeq ifne iflt ifge ifgt ifle if_icmpeq if_icmpne if_icmplt if_icmpge if_icmpgt if_icmple if_acmpeq if_acmpne goto jsr ret tableswitch lookupswitch ireturn lreturn freturn dreturn areturn return getstatic putstatic getfield putfield invokevirtual invokespecial invokestatic invokeinterface invokedynamic new newarray anewarray arraylength athrow checkcast instanceof monitorenter monitorexit wide multianewarray ifnull ifnonnull goto_w jsr_w'.split(' ');
export const OP: Record<string, number> = Object.fromEntries(OPS.map((n, i) => [n, i]));
const ATYPE: Record<number, string> = { 4: 'boolean', 5: 'char', 6: 'float', 7: 'double', 8: 'byte', 9: 'short', 10: 'int', 11: 'long' };
const CF: [number, string][] = [[1, 'public'], [0x10, 'final'], [0x20, 'super'], [0x200, 'interface'], [0x400, 'abstract'], [0x1000, 'synthetic'], [0x2000, 'annotation'], [0x4000, 'enum'], [0x8000, 'module']];
const MF: [number, string][] = [[1, 'public'], [2, 'private'], [4, 'protected'], [8, 'static'], [0x10, 'final'], [0x20, 'synchronized'], [0x40, 'bridge'], [0x80, 'varargs'], [0x100, 'native'], [0x400, 'abstract'], [0x800, 'strictfp'], [0x1000, 'synthetic']];
const FF: [number, string][] = [[1, 'public'], [2, 'private'], [4, 'protected'], [8, 'static'], [0x10, 'final'], [0x40, 'volatile'], [0x80, 'transient'], [0x1000, 'synthetic'], [0x4000, 'enum']];
export const flagsStr = (f: number, t: [number, string][]) => t.filter(([b]) => f & b).map(([, n]) => n).join(' ');

export function javaType(d: string): string { let a = 0; while (d[a] === '[') a++; const c = d[a]; const b = ({ B: 'byte', C: 'char', D: 'double', F: 'float', I: 'int', J: 'long', S: 'short', Z: 'boolean', V: 'void' } as any)[c] ?? d.slice(a + 1, -1).replace(/\//g, '.'); return b + '[]'.repeat(a); }
export function splitDesc(d: string): { params: string[]; ret: string } {
  const params: string[] = [];
  let i = 1;
  while (i < d.length && d[i] !== ')') { const s = i; while (d[i] === '[') i++; if (d[i] === 'L') i = d.indexOf(';', i); i++; params.push(d.slice(s, i)); if (i <= 0) break; }
  return { params, ret: d.slice(i + 1) };
}
export interface CpEntry { tag: number; a: number; b: number; v?: any }
export interface Code { maxStack: number; maxLocals: number; off: number; len: number; ex: { start: number; end: number; handler: number; type: string }[]; lines: [number, number][]; locals: { start: number; len: number; name: string; desc: string; slot: number }[] }
export interface JMember { flags: number; name: string; desc: string; attrs: Map<string, Buffer>; code?: Code; constant?: any; signature?: string; exceptions?: string[] }

export class JavaClass {
  readonly b: Buffer; minor = 0; major = 0; cp: CpEntry[] = []; flags = 0; name = ''; superName = ''; ifaces: string[] = []; fields: JMember[] = []; methods: JMember[] = []; attrs = new Map<string, Buffer>(); sourceFile = ''; signature = ''; bootstrap: { ref: string; args: string[] }[] = []; inner: { inner: string; outer: string; name: string; flags: number }[] = []; record?: { name: string; desc: string }[]; permitted?: string[];
  constructor(data: Uint8Array) {
    this.b = Buffer.isBuffer(data) ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    const c = new Cursor(this.b, false);
    if (c.ru32() !== 0xcafebabe) throw new Error('Signature de classe Java absente');
    this.minor = c.ru16(); this.major = c.ru16();
    const n = c.ru16();
    this.cp.push({ tag: 0, a: 0, b: 0 });
    for (let i = 1; i < n; i++) {
      const tag = c.ru8(), e: CpEntry = { tag, a: 0, b: 0 };
      switch (tag) {
        case 1: e.v = mutf8(c.rbytes(c.ru16())); break;
        case 3: e.v = c.ri32(); break;
        case 4: e.v = c.rbytes(4).readFloatBE(0); break;
        case 5: e.v = c.rbytes(8).readBigInt64BE(0); break;
        case 6: e.v = c.rbytes(8).readDoubleBE(0); break;
        case 7: case 8: case 16: case 19: case 20: e.a = c.ru16(); break;
        case 9: case 10: case 11: case 12: case 17: case 18: e.a = c.ru16(); e.b = c.ru16(); break;
        case 15: e.a = c.ru8(); e.b = c.ru16(); break;
        default: throw new Error(`constante de genre ${tag}`);
      }
      this.cp.push(e);
      if (tag === 5 || tag === 6) { this.cp.push({ tag: 0, a: 0, b: 0 }); i++; }
    }
    this.flags = c.ru16(); this.name = this.cls(c.ru16()); this.superName = this.cls(c.ru16());
    const ni = c.ru16(); for (let i = 0; i < ni; i++) this.ifaces.push(this.cls(c.ru16()));
    const member = (): JMember => { const m: JMember = { flags: c.ru16(), name: this.utf(c.ru16()), desc: this.utf(c.ru16()), attrs: new Map() }; const na = c.ru16(); for (let i = 0; i < na; i++) { const an = this.utf(c.ru16()), l = c.ru32(), at = c.pos; m.attrs.set(an, c.rbytes(l)); if (an === 'Code') m.code = this.#code(at); else if (an === 'Signature') m.signature = this.utf(this.b.readUInt16BE(at)); else if (an === 'ConstantValue') m.constant = this.const(this.b.readUInt16BE(at)); else if (an === 'Exceptions') m.exceptions = Array.from({ length: this.b.readUInt16BE(at) }, (_, k) => this.cls(this.b.readUInt16BE(at + 2 + k * 2))); } return m; };
    const nf = c.ru16(); for (let i = 0; i < nf; i++) this.fields.push(member());
    const nm = c.ru16(); for (let i = 0; i < nm; i++) this.methods.push(member());
    const na = c.ru16();
    for (let i = 0; i < na; i++) {
      const an = this.utf(c.ru16()), l = c.ru32(), at = c.pos, B = this.b;
      this.attrs.set(an, c.rbytes(l));
      if (an === 'SourceFile') this.sourceFile = this.utf(B.readUInt16BE(at));
      else if (an === 'Signature') this.signature = this.utf(B.readUInt16BE(at));
      else if (an === 'BootstrapMethods') { let p = at + 2; for (let k = B.readUInt16BE(at); k > 0; k--) { const ref = this.cpStr(B.readUInt16BE(p)), m = B.readUInt16BE(p + 2); p += 4; const args: string[] = []; for (let j = 0; j < m; j++, p += 2) args.push(this.cpStr(B.readUInt16BE(p))); this.bootstrap.push({ ref, args }); } }
      else if (an === 'InnerClasses') for (let k = 0; k < B.readUInt16BE(at); k++) { const p = at + 2 + k * 8; this.inner.push({ inner: this.cls(B.readUInt16BE(p)), outer: this.cls(B.readUInt16BE(p + 2)), name: this.utf(B.readUInt16BE(p + 4)), flags: B.readUInt16BE(p + 6) }); }
      else if (an === 'Record') { const rc = new Cursor(B, false); rc.pos = at; this.record = []; for (let k = rc.ru16(); k > 0; k--) { this.record.push({ name: this.utf(rc.ru16()), desc: this.utf(rc.ru16()) }); for (let j = rc.ru16(); j > 0; j--) { rc.ru16(); rc.rbytes(rc.ru32()); } } }
      else if (an === 'PermittedSubclasses') this.permitted = Array.from({ length: B.readUInt16BE(at) }, (_, k) => this.cls(B.readUInt16BE(at + 2 + k * 2)));
    }
  }
  utf(i: number): string { return this.cp[i]?.tag === 1 ? this.cp[i].v : ''; }
  cls(i: number): string { const e = this.cp[i]; return e?.tag === 7 ? this.utf(e.a) : ''; }
  nt(i: number): { name: string; desc: string } { const e = this.cp[i]; return e?.tag === 12 ? { name: this.utf(e.a), desc: this.utf(e.b) } : { name: '', desc: '' }; }
  ref(i: number): { cls: string; name: string; desc: string } { const e = this.cp[i]; return { cls: this.cls(e.a), ...this.nt(e.b) }; }
  const(i: number): any { const e = this.cp[i]; return !e ? undefined : e.tag === 8 ? this.utf(e.a) : e.tag === 7 ? this.utf(e.a) : e.v; }
  cpStr(i: number): string {
    const e = this.cp[i];
    switch (e?.tag) {
      case 1: return JSON.stringify(e.v); case 3: case 6: return String(e.v); case 4: return `${e.v}f`; case 5: return `${e.v}L`;
      case 7: return this.utf(e.a).replace(/\//g, '.'); case 8: return JSON.stringify(this.utf(e.a));
      case 9: { const r = this.ref(i); return `${r.cls.replace(/\//g, '.')}.${r.name} : ${javaType(r.desc)}`; }
      case 10: case 11: { const r = this.ref(i), d = splitDesc(r.desc); return `${r.cls.replace(/\//g, '.')}.${r.name}(${d.params.map(javaType).join(', ')}) : ${javaType(d.ret)}`; }
      case 15: return `${['', 'getField', 'getStatic', 'putField', 'putStatic', 'invokeVirtual', 'invokeStatic', 'invokeSpecial', 'newInvokeSpecial', 'invokeInterface'][e.a]} ${this.cpStr(e.b)}`;
      case 16: return this.utf(e.a); case 17: case 18: { const n = this.nt(e.b); return `#${e.a}:${n.name}${n.desc}`; }
      case 19: case 20: return this.utf(e.a);
    }
    return '?';
  }
  #code(at: number): Code {
    const B = this.b, len = B.readUInt32BE(at + 4), off = at + 8, r: Code = { maxStack: B.readUInt16BE(at), maxLocals: B.readUInt16BE(at + 2), off, len, ex: [], lines: [], locals: [] };
    let p = off + len;
    const ne = B.readUInt16BE(p); p += 2;
    for (let i = 0; i < ne; i++, p += 8) r.ex.push({ start: B.readUInt16BE(p), end: B.readUInt16BE(p + 2), handler: B.readUInt16BE(p + 4), type: this.cls(B.readUInt16BE(p + 6)) });
    const na = B.readUInt16BE(p); p += 2;
    for (let i = 0; i < na; i++) {
      const n = this.utf(B.readUInt16BE(p)), l = B.readUInt32BE(p + 2), q = p + 6;
      if (n === 'LineNumberTable') for (let k = 0; k < B.readUInt16BE(q); k++) r.lines.push([B.readUInt16BE(q + 2 + k * 4), B.readUInt16BE(q + 4 + k * 4)]);
      if (n === 'LocalVariableTable') for (let k = 0; k < B.readUInt16BE(q); k++) { const z = q + 2 + k * 10; r.locals.push({ start: B.readUInt16BE(z), len: B.readUInt16BE(z + 2), name: this.utf(B.readUInt16BE(z + 4)), desc: this.utf(B.readUInt16BE(z + 6)), slot: B.readUInt16BE(z + 8) }); }
      p = q + l;
    }
    return r;
  }
  get javaVersion(): string { return this.major >= 49 ? `Java ${this.major - 44}${this.minor === 0xffff ? ' (aperçu)' : ''}` : this.major >= 45 ? `Java 1.${this.major - 44}` : `version ${this.major}`; }
  get dotted() { return this.name.replace(/\//g, '.'); }
  get kind() { return this.flags & 0x2000 ? 'annotation' : this.flags & 0x200 ? 'interface' : this.flags & 0x4000 ? 'enum' : this.record ? 'record' : this.flags & 0x8000 ? 'module' : 'class'; }
  decl(m: JMember): string { const isM = m.desc.startsWith('('); if (!isM) return `${flagsStr(m.flags, FF)} ${javaType(m.desc)} ${m.name}${m.constant !== undefined ? ` = ${typeof m.constant === 'string' ? JSON.stringify(m.constant) : m.constant}` : ''}`.trim(); const d = splitDesc(m.desc); return `${flagsStr(m.flags, MF)} ${m.name === '<init>' || m.name === '<clinit>' ? '' : javaType(d.ret) + ' '}${m.name}(${d.params.map(javaType).join(', ')})${m.exceptions?.length ? ` throws ${m.exceptions.map((x) => x.replace(/\//g, '.')).join(', ')}` : ''}`.trim(); }
  *ins(m: JMember): Generator<{ pc: number; op: string; args: string; ref?: { cls: string; name: string; desc: string }; str?: string; target?: number }> {
    const k = m.code;
    if (!k) return;
    const B = this.b.subarray(k.off, k.off + k.len);
    for (let p = 0; p < B.length;) {
      const pc = p, o = B[p++], op = OPS[o] ?? `op_${o.toString(16)}`;
      if (o === 0x10) { yield { pc, op, args: String(B.readInt8(p)) }; p++; }
      else if (o === 0x11) { yield { pc, op, args: String(B.readInt16BE(p)) }; p += 2; }
      else if (o === 0x12) { const i = B[p++]; yield { pc, op, args: this.cpStr(i), str: this.cp[i]?.tag === 8 ? this.const(i) : undefined }; }
      else if (o === 0x13 || o === 0x14) { const i = B.readUInt16BE(p); p += 2; yield { pc, op, args: this.cpStr(i), str: this.cp[i]?.tag === 8 ? this.const(i) : undefined }; }
      else if ((o >= 0x15 && o <= 0x19) || (o >= 0x36 && o <= 0x3a) || o === 0xa9) { yield { pc, op, args: this.#local(k, B[p], pc) }; p++; }
      else if (o === 0x84) { yield { pc, op, args: `${this.#local(k, B[p], pc)}, ${B.readInt8(p + 1)}` }; p += 2; }
      else if ((o >= 0x99 && o <= 0xa8) || o === 0xc6 || o === 0xc7) { const t = pc + B.readInt16BE(p); p += 2; yield { pc, op, args: String(t), target: t }; }
      else if (o === 0xc8 || o === 0xc9) { const t = pc + B.readInt32BE(p); p += 4; yield { pc, op, args: String(t), target: t }; }
      else if (o === 0xaa) { p = (p + 3) & ~3; const d = pc + B.readInt32BE(p), lo = B.readInt32BE(p + 4), hi = B.readInt32BE(p + 8); p += 12; const c: string[] = []; for (let i = lo; i <= hi && p + 4 <= B.length; i++, p += 4) c.push(`${i}→${pc + B.readInt32BE(p)}`); yield { pc, op, args: `{ ${c.join(', ')}, défaut→${d} }` }; }
      else if (o === 0xab) { p = (p + 3) & ~3; const d = pc + B.readInt32BE(p), n = B.readInt32BE(p + 4); p += 8; const c: string[] = []; for (let i = 0; i < n && p + 8 <= B.length; i++, p += 8) c.push(`${B.readInt32BE(p)}→${pc + B.readInt32BE(p + 4)}`); yield { pc, op, args: `{ ${c.join(', ')}, défaut→${d} }` }; }
      else if (o >= 0xb2 && o <= 0xb8) { const i = B.readUInt16BE(p); p += 2; yield { pc, op, args: this.cpStr(i), ref: this.ref(i) }; }
      else if (o === 0xb9) { const i = B.readUInt16BE(p); p += 4; yield { pc, op, args: this.cpStr(i), ref: this.ref(i) }; }
      else if (o === 0xba) { const i = B.readUInt16BE(p); p += 4; const e = this.cp[i], bs = this.bootstrap[e?.a]; yield { pc, op, args: `${this.cpStr(i)}${bs ? ` via ${bs.ref}${bs.args.length ? ` [${bs.args.join(' ; ')}]` : ''}` : ''}` }; }
      else if (o === 0xbb || o === 0xbd || o === 0xc0 || o === 0xc1) { const i = B.readUInt16BE(p); p += 2; yield { pc, op, args: this.cpStr(i), ref: { cls: this.cls(i), name: '', desc: '' } }; }
      else if (o === 0xbc) yield { pc, op, args: ATYPE[B[p++]] ?? '?' };
      else if (o === 0xc5) { const i = B.readUInt16BE(p); yield { pc, op, args: `${this.cpStr(i)}, ${B[p + 2]}`, ref: { cls: this.cls(i), name: '', desc: '' } }; p += 3; }
      else if (o === 0xc4) { const w = B[p++], i = B.readUInt16BE(p); p += 2; let a = this.#local(k, i, pc); if (w === 0x84) { a += `, ${B.readInt16BE(p)}`; p += 2; } yield { pc, op: `wide ${OPS[w]}`, args: a }; }
      else yield { pc, op, args: '' };
    }
  }
  #local(k: Code, s: number, pc: number) { const l = k.locals.find((x) => x.slot === s && pc >= x.start - 2 && pc < x.start + x.len); return l ? `${s} (${l.name})` : String(s); }
  asm(m: JMember): string { const k = m.code; if (!k) return `${this.decl(m)};`; const ln = new Map(k.lines); return `${this.decl(m)}  // pile ${k.maxStack}, variables ${k.maxLocals}\n${[...this.ins(m)].map((i) => `${ln.has(i.pc) ? `  ; ligne ${ln.get(i.pc)}\n` : ''}${String(i.pc).padStart(6)}: ${i.op}${i.args ? ' ' + i.args : ''}`).join('\n')}${k.ex.length ? '\n  table des exceptions :\n' + k.ex.map((e) => `    ${e.start}..${e.end} → ${e.handler} ${e.type ? e.type.replace(/\//g, '.') : 'finally'}`).join('\n') : ''}`; }
  summary(): string { return `${flagsStr(this.flags & ~0x20, CF).replace(/\b(interface|annotation|enum|module)\b ?/g, '')} ${this.kind} ${this.dotted}${this.superName && this.superName !== 'java/lang/Object' ? ` extends ${this.superName.replace(/\//g, '.')}` : ''}${this.ifaces.length ? ` implements ${this.ifaces.map((x) => x.replace(/\//g, '.')).join(', ')}` : ''}`.trim(); }
  strings(): string[] { return this.cp.filter((e) => e.tag === 8).map((e) => this.utf(e.a)); }
}
export function mutf8(b: Buffer): string {
  let ascii = true;
  for (let i = 0; i < b.length; i++) if (b[i] === 0 || b[i] >= 0x80) { ascii = false; break; }
  if (ascii) return b.toString('latin1');
  let s = '';
  for (let i = 0; i < b.length;) { const a = b[i++]; if (a < 0x80) s += String.fromCharCode(a); else if ((a & 0xe0) === 0xc0) s += String.fromCharCode(((a & 0x1f) << 6) | (b[i++] & 0x3f)); else if ((a & 0xf0) === 0xe0) { s += String.fromCharCode(((a & 0xf) << 12) | ((b[i] & 0x3f) << 6) | (b[i + 1] & 0x3f)); i += 2; } else s += '�'; }
  return s;
}
export function toMutf8(s: string): Buffer { const o: number[] = []; for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if (c > 0 && c < 0x80) o.push(c); else if (c < 0x800) o.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); else o.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); } return Buffer.from(o); }

// ---------- Écriture ----------
export class Out { b: Buffer = Buffer.alloc(1024); n = 0; #g(k: number) { if (this.n + k > this.b.length) { const x = Buffer.alloc(Math.max(this.b.length * 2, this.n + k)); this.b.copy(x, 0, 0, this.n); this.b = x; } } u1(v: number) { this.#g(1); this.b[this.n++] = v & 255; return this; } u2(v: number) { this.#g(2); this.b.writeUInt16BE(v & 0xffff, this.n); this.n += 2; return this; } u4(v: number) { this.#g(4); this.b.writeUInt32BE(v >>> 0, this.n); this.n += 4; return this; } raw(x: Uint8Array) { this.#g(x.length); this.b.set(x, this.n); this.n += x.length; return this; } p2(at: number, v: number) { this.b.writeUInt16BE(v & 0xffff, at); } p4(at: number, v: number) { this.b.writeUInt32BE(v >>> 0, at); } get buf() { return this.b.subarray(0, this.n); } }
export class ClassWriter {
  cp: Buffer[] = []; idx = new Map<string, number>(); count = 1; bootstraps: Buffer[] = []; #bidx = new Map<string, number>();
  #add(key: string, b: () => Buffer, wide = false): number { let i = this.idx.get(key); if (i === undefined) { const body = b(); i = this.count; this.idx.set(key, i); this.cp.push(body); this.count += wide ? 2 : 1; if (this.count > 65000) throw new Error('table de constantes pleine'); } return i; }
  utf(s: string): number { return this.#add('u' + s, () => { const x = toMutf8(s); if (x.length > 65535) throw new Error('chaîne trop longue'); return new Out().u1(1).u2(x.length).raw(x).buf; }); }
  cls(s: string): number { const u = this.utf(s); return this.#add('c' + s, () => new Out().u1(7).u2(u).buf); }
  str(s: string): number { const u = this.utf(s); return this.#add('s' + s, () => new Out().u1(8).u2(u).buf); }
  int(v: number): number { return this.#add('i' + v, () => new Out().u1(3).u4(v).buf); }
  float(bits: number): number { return this.#add('f' + (bits >>> 0), () => new Out().u1(4).u4(bits).buf); }
  long(v: bigint): number { return this.#add('l' + v, () => { const b = Buffer.alloc(9); b[0] = 5; b.writeBigInt64BE(BigInt.asIntN(64, v), 1); return b; }, true); }
  double(v: bigint): number { return this.#add('d' + v, () => { const b = Buffer.alloc(9); b[0] = 6; b.writeBigInt64BE(BigInt.asIntN(64, v), 1); return b; }, true); }
  nt(n: string, d: string): number { const a = this.utf(n), b = this.utf(d); return this.#add(`n${n}\0${d}`, () => new Out().u1(12).u2(a).u2(b).buf); }
  field(c: string, n: string, d: string): number { const a = this.cls(c), b = this.nt(n, d); return this.#add(`F${c}\0${n}\0${d}`, () => new Out().u1(9).u2(a).u2(b).buf); }
  method(c: string, n: string, d: string, itf: boolean): number { const a = this.cls(c), b = this.nt(n, d); return this.#add(`${itf ? 'I' : 'M'}${c}\0${n}\0${d}`, () => new Out().u1(itf ? 11 : 10).u2(a).u2(b).buf); }
  handle(kind: number, ref: number): number { return this.#add(`H${kind}:${ref}`, () => new Out().u1(15).u1(kind).u2(ref).buf); }
  mtype(d: string): number { const u = this.utf(d); return this.#add('T' + d, () => new Out().u1(16).u2(u).buf); }
  bootstrap(h: number, args: number[]): number { const k = `${h}:${args.join()}`; let i = this.#bidx.get(k); if (i === undefined) { i = this.bootstraps.length; this.#bidx.set(k, i); const o = new Out().u2(h).u2(args.length); for (const a of args) o.u2(a); this.bootstraps.push(Buffer.from(o.buf)); } return i; }
  indy(b: number, n: string, d: string): number { const t = this.nt(n, d); return this.#add(`D${b}:${t}`, () => new Out().u1(18).u2(b).u2(t).buf); }
  attr(name: string, body: Uint8Array): Buffer { return Buffer.from(new Out().u2(this.utf(name)).u4(body.length).raw(body).buf); }
  finish(o: { flags: number; name: string; superName: string; ifaces: string[]; fields: Buffer[]; methods: Buffer[]; attrs: Buffer[]; major?: number }): Buffer {
    const tc = this.cls(o.name), sc = o.superName ? this.cls(o.superName) : 0, ic = o.ifaces.map((x) => this.cls(x));
    if (this.bootstraps.length) { const b = new Out().u2(this.bootstraps.length); for (const x of this.bootstraps) b.raw(x); o.attrs.push(this.attr('BootstrapMethods', b.buf)); }
    const w = new Out().u4(0xcafebabe).u2(0).u2(o.major ?? 52).u2(this.count);
    for (const x of this.cp) w.raw(x);
    w.u2(o.flags).u2(tc).u2(sc).u2(ic.length);
    for (const x of ic) w.u2(x);
    w.u2(o.fields.length); for (const x of o.fields) w.raw(x);
    w.u2(o.methods.length); for (const x of o.methods) w.raw(x);
    w.u2(o.attrs.length); for (const x of o.attrs) w.raw(x);
    return Buffer.from(w.buf);
  }
}
