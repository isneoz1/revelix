// Flash SWF : balises, ressources, bytecode ActionScript 3 (ABC) désassemblé et décompilé, actions AVM1.
import { inflateSync, constants } from 'node:zlib';
import { lzmaAlone } from '../archive/codecs.ts';
import { structure, type SBlock, type Term, type TryRegion } from './structure.ts';
import { escapeRegExp } from '../util/bin.ts';

const TAG: Record<number, string> = { 0: 'End', 1: 'ShowFrame', 2: 'DefineShape', 4: 'PlaceObject', 5: 'RemoveObject', 6: 'DefineBits', 7: 'DefineButton', 8: 'JPEGTables', 9: 'SetBackgroundColor', 10: 'DefineFont', 11: 'DefineText', 12: 'DoAction', 13: 'DefineFontInfo', 14: 'DefineSound', 15: 'StartSound', 17: 'DefineButtonSound', 18: 'SoundStreamHead', 19: 'SoundStreamBlock', 20: 'DefineBitsLossless', 21: 'DefineBitsJPEG2', 22: 'DefineShape2', 24: 'Protect', 26: 'PlaceObject2', 28: 'RemoveObject2', 32: 'DefineShape3', 33: 'DefineText2', 34: 'DefineButton2', 35: 'DefineBitsJPEG3', 36: 'DefineBitsLossless2', 37: 'DefineEditText', 39: 'DefineSprite', 41: 'ProductInfo', 43: 'FrameLabel', 45: 'SoundStreamHead2', 46: 'DefineMorphShape', 48: 'DefineFont2', 56: 'ExportAssets', 57: 'ImportAssets', 58: 'EnableDebugger', 59: 'DoInitAction', 60: 'DefineVideoStream', 61: 'VideoFrame', 64: 'EnableDebugger2', 65: 'ScriptLimits', 69: 'FileAttributes', 70: 'PlaceObject3', 71: 'ImportAssets2', 73: 'DefineFontAlignZones', 74: 'CSMTextSettings', 75: 'DefineFont3', 76: 'SymbolClass', 77: 'Metadata', 78: 'DefineScalingGrid', 82: 'DoABC', 83: 'DefineShape4', 84: 'DefineMorphShape2', 86: 'DefineSceneAndFrameLabelData', 87: 'DefineBinaryData', 88: 'DefineFontName', 89: 'StartSound2', 90: 'DefineBitsJPEG4', 91: 'DefineFont4', 93: 'EnableTelemetry' };
export interface SwfTag { code: number; name: string; off: number; size: number; data: Buffer; id?: number }
export class Swf {
  readonly version: number; readonly kind: string; readonly body: Buffer; readonly tags: SwfTag[] = []; frames = 0; rate = 0; width = 0; height = 0;
  #abc: { name: string; abc: Abc }[] | null = null;
  constructor(b: Buffer) {
    this.kind = b.toString('latin1', 0, 3); this.version = b[3];
    const len = b.readUInt32LE(4);
    if (this.kind === 'FWS') this.body = b.subarray(8);
    else if (this.kind === 'CWS') this.body = inflateSync(b.subarray(8), { finishFlush: constants.Z_SYNC_FLUSH, maxOutputLength: 1 << 30 });
    else if (this.kind === 'ZWS') { this.body = lzmaBody(b, b[12], Math.min(len - 8, 1 << 30)); }
    else throw new Error('SWF attendu');
    const s = this.body, nb = s[0] >> 3, bits = (at: number, n: number) => { let v = 0; for (let i = 0; i < n; i++) v = v * 2 + ((s[(at + i) >> 3] >> (7 - ((at + i) & 7))) & 1); return n && v >= 2 ** (n - 1) ? v - 2 ** n : v; };
    this.width = (bits(5 + nb, nb) - bits(5, nb)) / 20; this.height = (bits(5 + 3 * nb, nb) - bits(5 + 2 * nb, nb)) / 20;
    const p = (5 + nb * 4 + 7) >> 3;
    this.rate = s.readUInt16LE(p) / 256; this.frames = s.readUInt16LE(p + 2);
    this.#tags(p + 4, s.length, 0);
  }
  #tags(p: number, end: number, depth: number) {
    const s = this.body;
    while (p + 2 <= end && this.tags.length < 500_000) {
      const h = s.readUInt16LE(p), code = h >> 6; let n = h & 63; p += 2;
      if (n === 63) { if (p + 4 > end) return; n = s.readUInt32LE(p); p += 4; }
      const data = s.subarray(p, Math.min(end, p + n)), t: SwfTag = { code, name: TAG[code] ?? `Tag${code}`, off: p, size: n, data };
      if (data.length >= 2 && [2, 6, 7, 10, 11, 14, 20, 21, 22, 32, 33, 34, 35, 36, 37, 39, 46, 48, 60, 75, 83, 84, 87, 88, 90, 91].includes(code)) t.id = data.readUInt16LE(0);
      this.tags.push(t);
      if (code === 39 && depth < 4) this.#tags(p + 4, Math.min(end, p + n), depth + 1);
      p += n;
      if (!code && depth) return;
    }
  }
  /** Classes attachées aux symboles. */
  symbols(): Map<number, string> { const m = new Map<number, string>(); for (const t of this.tags) if (t.code === 76 || t.code === 56) { let p = 2; for (let i = t.data.readUInt16LE(0); i > 0 && p + 2 < t.data.length; i--) { const id = t.data.readUInt16LE(p), z = t.data.indexOf(0, p + 2); if (z < 0) break; m.set(id, t.data.toString('utf8', p + 2, z)); p = z + 1; } } return m; }
  abcs(): { name: string; abc: Abc }[] { return (this.#abc ??= this.tags.filter((t) => t.code === 82 || t.code === 72).flatMap((t, i) => { const z = t.code === 82 ? t.data.indexOf(0, 4) : -1, name = z > 4 ? t.data.toString('utf8', 4, z) : `abc${i}`; try { return [{ name, abc: new Abc(Buffer.from(t.data.subarray(t.code === 82 ? z + 1 : 0))) }]; } catch { return []; } })); }
  files(): { name: string; data: () => Buffer; info: string }[] {
    const sy = this.symbols(), out: { name: string; data: () => Buffer; info: string }[] = [], nm = (t: SwfTag) => `${t.id ?? t.off}${sy.get(t.id ?? -1) ? '_' + sy.get(t.id!)!.replace(/[^\w.-]/g, '_') : ''}`;
    for (const t of this.tags) {
      const d = t.data;
      if (t.code === 87) out.push({ name: `donnees/${nm(t)}.bin`, data: () => d.subarray(6), info: 'données' });
      else if (t.code === 21) out.push({ name: `images/${nm(t)}.${d[2] === 0x89 ? 'png' : d[2] === 0x47 ? 'gif' : 'jpg'}`, data: () => d.subarray(2), info: 'image' });
      else if (t.code === 35 || t.code === 90) out.push({ name: `images/${nm(t)}.jpg`, data: () => d.subarray(t.code === 90 ? 8 : 6, 6 + d.readUInt32LE(2)), info: 'image (alpha séparé)' });
      else if (t.code === 20 || t.code === 36) out.push({ name: `images/${nm(t)}.raw`, data: () => inflateSync(d.subarray(d[2] === 3 ? 8 : 7), { finishFlush: constants.Z_SYNC_FLUSH }), info: `pixels ${d.readUInt16LE(3)}×${d.readUInt16LE(5)} format ${d[2]}` });
      else if (t.code === 14) out.push({ name: `sons/${nm(t)}.${['pcm', 'adpcm', 'mp3', 'pcm', 'nelly', 'nelly', 'nelly', '', '', '', '', 'spx'][d[2] >> 4] || 'bin'}`, data: () => d.subarray((d[2] >> 4) === 2 ? 9 : 7), info: 'son' });
      else if (t.code === 82) { const z = d.indexOf(0, 4); out.push({ name: `abc/${(d.toString('utf8', 4, z) || String(t.off)).replace(/[^\w.-]/g, '_')}.abc`, data: () => d.subarray(z + 1), info: 'ActionScript 3' }); }
      else if (t.code === 12 || t.code === 59) out.push({ name: `actions/${t.off}.txt`, data: () => Buffer.from(avm1(t.code === 59 ? d.subarray(2) : d)), info: 'ActionScript 1/2' });
    }
    return out;
  }
  overview(): any {
    const cnt = new Map<string, number>(); for (const t of this.tags) cnt.set(t.name, (cnt.get(t.name) ?? 0) + 1);
    const g = (c: number) => this.tags.find((t) => t.code === c)?.data, fa = g(69), md = g(77), a = this.abcs(), pi = g(41);
    return { format: `Flash SWF ${this.version} (${({ FWS: 'non compressé', CWS: 'zlib', ZWS: 'LZMA' } as any)[this.kind]})`, dimensions: `${this.width}×${this.height}`, images: this.frames, cadence: this.rate, actionscript3: fa && fa[0] & 8 ? 'oui' : 'non', acces_reseau: fa ? (fa[0] & 1 ? 'oui' : 'non') : undefined, compilateur: pi && pi.length >= 26 ? `${pi.readUInt32LE(0)}.${pi[8]}.${pi[9]} (${new Date(Number(pi.readBigUInt64LE(18))).toISOString().slice(0, 10)})` : undefined, metadonnees: md ? md.toString('utf8').replace(/\0+$/, '').slice(0, 1500) : undefined, protege: this.tags.some((t) => t.code === 24) ? 'oui' : 'non', balises: Object.fromEntries([...cnt].sort((x, y) => y[1] - x[1]).slice(0, 60)), classes: a.reduce((s, x) => s + x.abc.classes.length, 0), methodes: a.reduce((s, x) => s + x.abc.methods.length, 0), symboles: [...this.symbols()].slice(0, 100).map(([k, v]) => `${k} ${v}`) };
  }
}
function lzmaBody(b: Buffer, props: number, size: number): Buffer { const head = Buffer.alloc(13); head[0] = props; b.copy(head, 1, 13, 17); head.writeBigUInt64LE(BigInt(size), 5); return lzmaAlone(Buffer.concat([head, b.subarray(17)])); }

// ---------- AVM1 ----------
const A1: Record<number, string> = { 4: 'nextFrame', 5: 'prevFrame', 6: 'play', 7: 'stop', 9: 'stopSounds', 0x0a: 'add', 0x0b: 'subtract', 0x0c: 'multiply', 0x0d: 'divide', 0x0e: 'equals', 0x0f: 'less', 0x10: 'and', 0x11: 'or', 0x12: 'not', 0x13: 'stringEquals', 0x14: 'stringLength', 0x17: 'pop', 0x18: 'toInteger', 0x1c: 'getVariable', 0x1d: 'setVariable', 0x20: 'setTarget2', 0x21: 'stringAdd', 0x22: 'getProperty', 0x23: 'setProperty', 0x26: 'trace', 0x2a: 'throw', 0x2b: 'cast', 0x30: 'random', 0x34: 'getTime', 0x3a: 'delete', 0x3b: 'delete2', 0x3c: 'defineLocal', 0x3d: 'callFunction', 0x3e: 'return', 0x3f: 'modulo', 0x40: 'newObject', 0x41: 'defineLocal2', 0x42: 'initArray', 0x43: 'initObject', 0x44: 'typeOf', 0x46: 'enumerate', 0x47: 'add2', 0x48: 'less2', 0x49: 'equals2', 0x4a: 'toNumber', 0x4b: 'toString', 0x4c: 'pushDuplicate', 0x4d: 'stackSwap', 0x4e: 'getMember', 0x4f: 'setMember', 0x50: 'increment', 0x51: 'decrement', 0x52: 'callMethod', 0x53: 'newMethod', 0x54: 'instanceOf', 0x55: 'enumerate2', 0x60: 'bitAnd', 0x61: 'bitOr', 0x62: 'bitXor', 0x63: 'bitLShift', 0x64: 'bitRShift', 0x65: 'bitURShift', 0x66: 'strictEquals', 0x67: 'greater', 0x68: 'stringGreater', 0x69: 'extends', 0x81: 'gotoFrame', 0x83: 'getURL', 0x87: 'storeRegister', 0x88: 'constantPool', 0x8a: 'waitForFrame', 0x8b: 'setTarget', 0x8c: 'gotoLabel', 0x8e: 'defineFunction2', 0x8f: 'try', 0x94: 'with', 0x96: 'push', 0x99: 'jump', 0x9a: 'getURL2', 0x9b: 'defineFunction', 0x9d: 'if', 0x9e: 'call', 0x9f: 'gotoFrame2' };
export function avm1(d: Buffer): string {
  const out: string[] = []; let pool: string[] = [];
  for (let p = 0; p < d.length;) {
    const at = p, c = d[p++]; if (!c) break;
    const n = c & 0x80 ? d.readUInt16LE(p) : 0; if (c & 0x80) p += 2;
    const e = Math.min(d.length, p + n), z = (q: number): [string, number] => { const k = d.indexOf(0, q); return [d.toString('utf8', q, k < 0 ? e : k), (k < 0 ? e : k) + 1]; }; let t = '';
    try {
      if (c === 0x88) { pool = []; let q = p + 2; for (let i = d.readUInt16LE(p); i > 0 && q < e; i--) { const [s, k] = z(q); pool.push(s); q = k; } t = `${pool.length} constantes`; }
      else if (c === 0x96) { const l: string[] = []; for (let q = p; q < e;) { const k = d[q++]; if (k === 0) { const [s, r] = z(q); l.push(JSON.stringify(s)); q = r; } else if (k === 1) { l.push(String(d.readFloatLE(q))); q += 4; } else if (k === 2) l.push('null'); else if (k === 3) l.push('undefined'); else if (k === 4) l.push(`r${d[q++]}`); else if (k === 5) l.push(d[q++] ? 'true' : 'false'); else if (k === 6) { const b = Buffer.alloc(8); d.copy(b, 4, q, q + 4); d.copy(b, 0, q + 4, q + 8); l.push(String(b.readDoubleLE(0))); q += 8; } else if (k === 7) { l.push(String(d.readInt32LE(q))); q += 4; } else if (k === 8) l.push(JSON.stringify(pool[d[q++]] ?? '?')); else if (k === 9) { l.push(JSON.stringify(pool[d.readUInt16LE(q)] ?? '?')); q += 2; } else break; } t = l.join(', '); }
      else if (c === 0x99 || c === 0x9d) t = `→ ${e + d.readInt16LE(p)}`; else if (c === 0x83) { const [u, q] = z(p), [w] = z(q); t = `${JSON.stringify(u)} ${JSON.stringify(w)}`; } else if (c === 0x8c || c === 0x8b) t = JSON.stringify(z(p)[0]); else if (c === 0x81) t = String(d.readUInt16LE(p)); else if (c === 0x87) t = `r${d[p]}`; else if (c === 0x9b || c === 0x8e) { const [s, q] = z(p); t = `${s || '(anonyme)'} (${d.readUInt16LE(q)} paramètres)`; } else if (n) t = d.toString('hex', p, Math.min(e, p + 24));
    } catch { t = 'illisible'; }
    out.push(`${String(at).padStart(6)}  ${A1[c] ?? '0x' + c.toString(16)} ${t}`.trimEnd());
    p = e;
  }
  return out.join('\n');
}

// ---------- ABC (AVM2) ----------
// u : u30 ; s : chaîne ; i : entier ; w : non signé ; d : double ; n : espace ; m : nom ; M : méthode ; C : classe ; b : octet ; j : saut ; L : lookupswitch
const OPS: Record<number, [string, string]> = {}; for (const [k, v] of Object.entries({ 1: 'bkpt', 2: 'nop', 3: 'throw', 4: 'getsuper:m', 5: 'setsuper:m', 6: 'dxns:s', 7: 'dxnslate', 8: 'kill:u', 9: 'label', 0x0c: 'ifnlt:j', 0x0d: 'ifnle:j', 0x0e: 'ifngt:j', 0x0f: 'ifnge:j', 0x10: 'jump:j', 0x11: 'iftrue:j', 0x12: 'iffalse:j', 0x13: 'ifeq:j', 0x14: 'ifne:j', 0x15: 'iflt:j', 0x16: 'ifle:j', 0x17: 'ifgt:j', 0x18: 'ifge:j', 0x19: 'ifstricteq:j', 0x1a: 'ifstrictne:j', 0x1b: 'lookupswitch:L', 0x1c: 'pushwith', 0x1d: 'popscope', 0x1e: 'nextname', 0x1f: 'hasnext', 0x20: 'pushnull', 0x21: 'pushundefined', 0x23: 'nextvalue', 0x24: 'pushbyte:b', 0x25: 'pushshort:u', 0x26: 'pushtrue', 0x27: 'pushfalse', 0x28: 'pushnan', 0x29: 'pop', 0x2a: 'dup', 0x2b: 'swap', 0x2c: 'pushstring:s', 0x2d: 'pushint:i', 0x2e: 'pushuint:w', 0x2f: 'pushdouble:d', 0x30: 'pushscope', 0x31: 'pushnamespace:n', 0x32: 'hasnext2:uu', 0x40: 'newfunction:M', 0x41: 'call:u', 0x42: 'construct:u', 0x43: 'callmethod:uu', 0x44: 'callstatic:Mu', 0x45: 'callsuper:mu', 0x46: 'callproperty:mu', 0x47: 'returnvoid', 0x48: 'returnvalue', 0x49: 'constructsuper:u', 0x4a: 'constructprop:mu', 0x4c: 'callproplex:mu', 0x4e: 'callsupervoid:mu', 0x4f: 'callpropvoid:mu', 0x53: 'applytype:u', 0x55: 'newobject:u', 0x56: 'newarray:u', 0x57: 'newactivation', 0x58: 'newclass:C', 0x59: 'getdescendants:m', 0x5a: 'newcatch:u', 0x5d: 'findpropstrict:m', 0x5e: 'findproperty:m', 0x5f: 'finddef:m', 0x60: 'getlex:m', 0x61: 'setproperty:m', 0x62: 'getlocal:u', 0x63: 'setlocal:u', 0x64: 'getglobalscope', 0x65: 'getscopeobject:b', 0x66: 'getproperty:m', 0x68: 'initproperty:m', 0x6a: 'deleteproperty:m', 0x6c: 'getslot:u', 0x6d: 'setslot:u', 0x6e: 'getglobalslot:u', 0x6f: 'setglobalslot:u', 0x70: 'convert_s', 0x71: 'esc_xelem', 0x72: 'esc_xattr', 0x73: 'convert_i', 0x74: 'convert_u', 0x75: 'convert_d', 0x76: 'convert_b', 0x77: 'convert_o', 0x78: 'checkfilter', 0x80: 'coerce:m', 0x82: 'coerce_a', 0x85: 'coerce_s', 0x86: 'astype:m', 0x87: 'astypelate', 0x90: 'negate', 0x91: 'increment', 0x92: 'inclocal:u', 0x93: 'decrement', 0x94: 'declocal:u', 0x95: 'typeof', 0x96: 'not', 0x97: 'bitnot', 0xa0: 'add', 0xa1: 'subtract', 0xa2: 'multiply', 0xa3: 'divide', 0xa4: 'modulo', 0xa5: 'lshift', 0xa6: 'rshift', 0xa7: 'urshift', 0xa8: 'bitand', 0xa9: 'bitor', 0xaa: 'bitxor', 0xab: 'equals', 0xac: 'strictequals', 0xad: 'lessthan', 0xae: 'lessequals', 0xaf: 'greaterthan', 0xb0: 'greaterequals', 0xb1: 'instanceof', 0xb2: 'istype:m', 0xb3: 'istypelate', 0xb4: 'in', 0xc0: 'increment_i', 0xc1: 'decrement_i', 0xc2: 'inclocal_i:u', 0xc3: 'declocal_i:u', 0xc4: 'negate_i', 0xc5: 'add_i', 0xc6: 'subtract_i', 0xc7: 'multiply_i', 0xd0: 'getlocal_0', 0xd1: 'getlocal_1', 0xd2: 'getlocal_2', 0xd3: 'getlocal_3', 0xd4: 'setlocal_0', 0xd5: 'setlocal_1', 0xd6: 'setlocal_2', 0xd7: 'setlocal_3', 0xef: 'debug:bsbu', 0xf0: 'debugline:u', 0xf1: 'debugfile:s' })) { const [n, a] = v.split(':'); OPS[Number(k)] = [n, a ?? '']; }
for (const [k, n] of [[0x35, 'li8'], [0x36, 'li16'], [0x37, 'li32'], [0x38, 'lf32'], [0x39, 'lf64'], [0x3a, 'si8'], [0x3b, 'si16'], [0x3c, 'si32'], [0x3d, 'sf32'], [0x3e, 'sf64'], [0x50, 'sxi1'], [0x51, 'sxi8'], [0x52, 'sxi16'], [0x81, 'coerce_b'], [0x83, 'coerce_i'], [0x84, 'coerce_d'], [0x88, 'coerce_u'], [0x89, 'coerce_o']] as [number, string][]) OPS[k] = [n, ''];

interface MN { kind: number; ns: number; name: number; set?: number; types?: number[] }
export interface AMethod { ret: number; params: number[]; name: string; flags: number; opts: [number, number][]; names: string[]; body?: ABody }
interface ABody { method: number; code: Buffer; maxStack: number; locals: number; ex: { from: number; to: number; target: number; type: number; name: number }[]; traits: ATrait[] }
export interface ATrait { name: number; kind: number; attr: number; a: number; b: number; c?: number; vk?: number }
export interface AClass { name: string; base: string; iface: string[]; flags: number; init: number; cinit: number; traits: ATrait[]; statics: ATrait[] }
export interface AIns { pc: number; op: string; a: number[]; text: string; next: number }
export class Abc {
  readonly ints: number[] = [0]; readonly uints: number[] = [0]; readonly dbls: number[] = [NaN]; readonly strs: string[] = ['']; readonly nss: { k: number; n: number }[] = [{ k: 0, n: 0 }]; readonly sets: number[][] = [[]]; readonly mns: MN[] = [{ kind: 0, ns: 0, name: 0 }]; readonly methods: AMethod[] = []; readonly classes: AClass[] = []; readonly scripts: { init: number; traits: ATrait[] }[] = []; version = '';
  constructor(b: Buffer) {
    let p = 4;
    this.version = `${b.readUInt16LE(2)}.${b.readUInt16LE(0)}`;
    const u = (): number => { let v = 0; for (let i = 0; i < 5; i++) { const c = b[p++]; if (c === undefined) throw new RangeError('ABC tronqué'); v += (c & 127) * 2 ** (7 * i); if (c < 128) break; } return v % 4294967296; }, rep = (n: number, f: () => void) => { if (n > b.length) throw new RangeError('ABC incohérent'); for (let i = 1; i < n; i++) f(); };
    rep(u(), () => this.ints.push(u() | 0)); rep(u(), () => this.uints.push(u() >>> 0)); rep(u(), () => { this.dbls.push(b.readDoubleLE(p)); p += 8; }); rep(u(), () => { const n = u(); this.strs.push(b.toString('utf8', p, p + n)); p += n; });
    rep(u(), () => this.nss.push({ k: b[p++], n: u() })); rep(u(), () => { const n = u(); if (n > b.length) throw new RangeError('ABC'); this.sets.push(Array.from({ length: n }, u)); });
    rep(u(), () => { const k = b[p++]; if (k === 7 || k === 0x0d) this.mns.push({ kind: k, ns: u(), name: u() }); else if (k === 0x0f || k === 0x10) this.mns.push({ kind: k, ns: 0, name: u() }); else if (k === 0x11 || k === 0x12) this.mns.push({ kind: k, ns: 0, name: 0 }); else if (k === 9 || k === 0x0e) { const name = u(); this.mns.push({ kind: k, ns: 0, name, set: u() }); } else if (k === 0x1b || k === 0x1c) this.mns.push({ kind: k, ns: 0, name: 0, set: u() }); else if (k === 0x1d) { const q = u(), n = u(); this.mns.push({ kind: k, ns: 0, name: q, types: Array.from({ length: Math.min(n, 64) }, u) }); } else throw new Error(`ABC : nom de genre ${k}`); });
    const lim = (n: number) => { if (n > b.length) throw new RangeError('ABC incohérent'); return n; };
    for (let n = lim(u()); n > 0; n--) { const pc = lim(u()), ret = u(), params = Array.from({ length: pc }, u), name = this.strs[u()] ?? '', flags = b[p++], m: AMethod = { ret, params, name, flags, opts: [], names: [] }; if (flags & 8) m.opts = Array.from({ length: lim(u()) }, () => [u(), b[p++]] as [number, number]); if (flags & 0x80) m.names = params.map(() => this.strs[u()] ?? ''); this.methods.push(m); }
    for (let n = lim(u()); n > 0; n--) { u(); const k = lim(u()); for (let i = 0; i < k * 2; i++) u(); }
    const traits = (): ATrait[] => Array.from({ length: lim(u()) }, () => { const name = u(), kb = b[p++], kind = kb & 15, t: ATrait = { name, kind, attr: kb >> 4, a: u(), b: u() }; if (kind === 0 || kind === 6) { t.c = u(); if (t.c) t.vk = b[p++]; } if (t.attr & 4) { const m = lim(u()); for (let i = 0; i < m; i++) u(); } return t; });
    const nc = lim(u());
    for (let i = 0; i < nc; i++) { const name = this.mn(u()), base = this.mn(u()), flags = b[p++]; if (flags & 8) u(); const iface = Array.from({ length: lim(u()) }, () => this.mn(u())), init = u(); this.classes.push({ name, base, iface, flags, init, cinit: 0, traits: traits(), statics: [] }); }
    for (const c of this.classes) { c.cinit = u(); c.statics = traits(); }
    for (let n = lim(u()); n > 0; n--) this.scripts.push({ init: u(), traits: traits() });
    for (let n = lim(u()); n > 0; n--) { const method = u(), maxStack = u(), locals = u(); u(); u(); const len = u(), code = b.subarray(p, p + len); p += len; const ex = Array.from({ length: lim(u()) }, () => ({ from: u(), to: u(), target: u(), type: u(), name: u() })), m = this.methods[method], body = { method, code, maxStack, locals, ex, traits: traits() }; if (m) m.body = body; }
  }
  nsName(i: number): string { return this.strs[this.nss[i]?.n ?? 0] ?? ''; }
  mn(i: number, full = true): string { const m = this.mns[i]; if (!i || !m) return '*'; if (m.types) return `${this.mn(m.name, false)}.<${m.types.map((x) => this.mn(x, false)).join(', ')}>`; const n = this.strs[m.name] || (m.kind >= 0x11 ? '?' : '*'), ns = m.ns ? this.nsName(m.ns) : ''; return full && ns && !/^(http|:)/.test(ns) && (this.nss[m.ns]?.k === 0x16 || this.nss[m.ns]?.k === 8) ? `${ns}.${n}` : n; }
  runtime(i: number): number { const k = this.mns[i]?.kind ?? 0; return k === 0x0f || k === 0x10 ? 1 : k === 0x11 || k === 0x12 ? 2 : k === 0x1b || k === 0x1c ? 1 : 0; }
  sig(m: AMethod, name: string): string { const ps = m.params.map((t, i) => { const o = i - (m.params.length - m.opts.length); return `${nameOk(m.names[i]) || 'arg' + (i + 1)}:${this.mn(t, false)}${o >= 0 && m.opts[o] ? ` = ${this.value(m.opts[o][0], m.opts[o][1])}` : ''}`; }); if (m.flags & 4) ps.push('...rest'); return `function ${name}(${ps.join(', ')}):${this.mn(m.ret, false)}`; }
  value(i: number, k: number): string { switch (k) { case 1: return JSON.stringify(this.strs[i] ?? ''); case 3: return String(this.ints[i]); case 4: return String(this.uints[i]); case 6: return String(this.dbls[i]); case 10: return 'false'; case 11: return 'true'; case 12: return 'null'; case 0: return 'undefined'; default: return JSON.stringify(this.nsName(i)); } }
  *ins(body: ABody): Generator<AIns> {
    const c = body.code; let p = 0;
    const u = (): number => { let v = 0; for (let i = 0; i < 5; i++) { const x = c[p++] ?? 0; v += (x & 127) * 2 ** (7 * i); if (x < 128) break; } return v; }, s24 = () => { const v = c.readIntLE(p, 3); p += 3; return v; };
    while (p < c.length) {
      const pc = p, o = OPS[c[p++]]; if (!o) { yield { pc, op: `op_${c[pc].toString(16)}`, a: [], text: '', next: p }; continue; }
      const a: number[] = [], t: string[] = [];
      for (const k of o[1]) { if (k === 'j') { if (p + 3 > c.length) return; const d = s24(); a.push(p + d); t.push(`L${p + d}`); } else if (k === 'L') { if (p + 3 > c.length) return; a.push(pc + s24()); const n = u(); if (n > c.length) return; for (let i = 0; i <= n && p + 3 <= c.length; i++) a.push(pc + s24()); t.push(a.map((x) => `L${x}`).join(', ')); } else if (k === 'b') { const v = c.readInt8(p++); a.push(v); t.push(String(v)); } else { const v = u(); a.push(v); t.push(k === 's' ? JSON.stringify(this.strs[v] ?? '') : k === 'i' ? String(this.ints[v]) : k === 'w' ? String(this.uints[v]) : k === 'd' ? String(this.dbls[v]) : k === 'm' ? this.mn(v) : k === 'n' ? JSON.stringify(this.nsName(v)) : k === 'C' ? this.classes[v]?.name ?? String(v) : k === 'M' ? `méthode ${v} ${this.methods[v]?.name ?? ''}` : String(v)); } }
      yield { pc, op: o[0], a, text: t.join(', '), next: p };
    }
  }
  dis(m: AMethod): string { if (!m.body) return '// native'; const L = [...this.ins(m.body)], tg = new Set(L.flatMap((i) => (/^(if|jump|lookup)/.test(i.op) ? i.a : []))); return L.map((i) => `${tg.has(i.pc) ? `L${i.pc}:\n` : ''}${String(i.pc).padStart(6)}  ${i.op.padEnd(16)} ${i.text}`.trimEnd()).join('\n'); }
  /** Corps d'une méthode en ActionScript 3. */
  source(m: AMethod, ind = '    '): string {
    const b = m.body; if (!b) return '';
    try { return this.#run(m, b).map((l) => ind + l).join('\n'); } catch (e: any) { return `${ind}// décompilation impossible (${e.message}) ; bytecode :\n${this.dis(m).split('\n').map((l) => `${ind}// ${l}`).join('\n')}`; }
  }
  #run(m: AMethod, b: ABody): string[] {
    const L = [...this.ins(b)], at = new Map(L.map((x, i) => [x.pc, i])), lead = new Set<number>([0]);
    for (const i of L) { if (/^(if|jump$)/.test(i.op)) { lead.add(i.a[0]); lead.add(i.next); } else if (i.op === 'lookupswitch') { i.a.forEach((x) => lead.add(x)); lead.add(i.next); } else if (/^(return|throw)/.test(i.op)) lead.add(i.next); }
    for (const e of b.ex) { lead.add(e.from); lead.add(e.to); lead.add(e.target); }
    const starts = [...lead].filter((x) => at.has(x)).sort((x, y) => x - y), names = new Map<number, string>([[0, 'this']]);
    m.params.forEach((_t, i) => names.set(i + 1, nameOk(m.names[i]) || `arg${i + 1}`)); if (m.flags & 4) names.set(m.params.length + 1, 'rest'); if (m.flags & 1) names.set(m.params.length + 1, 'arguments');
    for (const i of L) if (i.op === 'debug' && i.a[0] === 1 && this.strs[i.a[1]] && !names.has(i.a[2] + 1)) names.set(i.a[2] + 1, nameOk(this.strs[i.a[1]]) || `_loc${i.a[2] + 1}`);
    const nparam = m.params.length + (m.flags & 5 ? 1 : 0), loc = (i: number) => names.get(i) ?? `_loc${i}`, declared = new Set<string>();
    const mixed = new Set<string>(); let blocks = new Map<number, SBlock>(), grew = true, tmp = 0;
    const P = (s: string) => (/^[\w.$]+(\([^()]*\)|\[[^[\]]*\])*$|^"(?:[^"\\]|\\.)*"$|^-?\d[\d.]*$/.test(s) || (/^\(/.test(s) && /\)$/.test(s) && balanced(s.slice(1, -1))) ? s : `(${s})`);
    const effect = (s: string) => /[\w)\]]\(|^new |\+\+|--|\bdelete /.test(s.replace(/"(?:[^"\\]|\\.)*"/g, '""'));
    for (let round = 0; round < 5 && grew; round++) {
      grew = false; tmp = 0; blocks = new Map();
      const entry = new Map<number, string[]>(); for (const e of b.ex) entry.set(e.target, ['e']);
      for (let s = 0; s < starts.length; s++) {
        const from = at.get(starts[s])!, to = s + 1 < starts.length ? at.get(starts[s + 1])! : L.length, st: string[] = [...(entry.get(starts[s]) ?? [])], out: string[] = [];
        let term: Term = s + 1 < starts.length ? { k: 'goto', to: starts[s + 1] } : { k: 'end' };
        const pop = () => st.pop() ?? 'pile', popn = (n: number) => { const r: string[] = []; for (let i = 0; i < n; i++) r.unshift(pop()); return r; };
        const freeze = (i: number) => { const t = `tmp${++tmp}`; out.push(`var ${t} = ${st[i]};`); st[i] = t; }, spill = () => { for (let i = 0; i < st.length; i++) if (effect(st[i]) || /[.[]/.test(st[i].replace(/"(?:[^"\\]|\\.)*"|\d+\.\d+/g, ''))) freeze(i); };
        const emit = (x: string) => { spill(); out.push(x + ';'); };
        const bin = (o: string) => { const y = pop(), x = pop(); st.push(`${P(x)} ${o} ${P(y)}`); };
        const member = (mi: number): { name: (obj: string) => string } => { const rt = this.runtime(mi), k = this.mns[mi]?.kind ?? 0; if (!rt) { const n = this.mn(mi, false); return { name: (o) => (o === '' ? n : /^[A-Za-z_$][\w$]*$/.test(n) ? `${P(o)}.${k === 0x0d || k === 0x0e ? '@' : ''}${n}` : `${P(o)}["${n}"]`) }; } const idx = k === 0x0f || k === 0x10 ? this.mn(mi, false) : pop(); if (k === 0x0f || k === 0x10 || k === 0x11 || k === 0x12) { pop(); } return { name: (o) => (/^"[A-Za-z_$][\w$]*"$/.test(idx) ? `${P(o)}.${idx.slice(1, -1)}` : `${P(o)}[${idx}]`) }; };
        const prop = (mi: number) => { const mm = member(mi), o = pop(); return mm.name(o === '\u0001' ? '' : o.startsWith('\u0001') ? '' : o); };
        const carry = (targets: number[]) => { const vals = st.map((x) => x); if (!vals.length) return; for (const t of new Set(targets)) { const have = entry.get(t), nm = vals.map((x, k) => { const key = `${t}:${k}`; if (!mixed.has(key)) { if (have ? have[k] !== x : !/^(?:\u0001.*|this|null|true|false|-?\d[\d.]*|"(?:[^"\\]|\\.)*"|tmp\d+|e)$/.test(x)) { mixed.add(key); grew = true; } else return x; } return `s${t}_${k}`; }); nm.forEach((n, k) => { if (n === `s${t}_${k}` && n !== vals[k]) { out.push(`${n} = ${vals[k]};`); if (effect(vals[k])) vals[k] = n; } }); if (!have) entry.set(t, nm); } };
        const set = (i: number, v: string) => { const n = loc(i); for (let k = 0; k < st.length; k++) if (effect(st[k]) || new RegExp(`(?<![\\w.])${escapeRegExp(n)}(?!\\w)`).test(st[k])) freeze(k); if (v === n) return; const dcl = i > nparam && i > 0 && !declared.has(n); if (dcl) declared.add(n); out.push(`${n} = ${v};`); };
        for (let q = from; q < to; q++) {
          const { op, a, next } = L[q]; let r: RegExpMatchArray | null;
          if (/^(nop|label|debug|debugline|debugfile|pushscope|popscope|kill|coerce|coerce_a|coerce_s|convert_o|checkfilter|bkpt)$/.test(op)) { if (op === 'pushscope') pop(); continue; }
          if ((r = op.match(/^getlocal(?:_(\d))?$/))) st.push(loc(r[1] !== undefined ? Number(r[1]) : a[0]));
          else if ((r = op.match(/^setlocal(?:_(\d))?$/))) set(r[1] !== undefined ? Number(r[1]) : a[0], pop());
          else if (op === 'pushstring' || op === 'pushint' || op === 'pushuint' || op === 'pushdouble' || op === 'pushbyte' || op === 'pushshort') st.push(op === 'pushshort' ? String((a[0] << 16) >> 16) : L[q].text);
          else if ((r = op.match(/^push(null|undefined|true|false|nan)$/))) st.push(r[1] === 'nan' ? 'NaN' : r[1]);
          else if (op === 'pushnamespace') st.push(L[q].text);
          else if (op === 'dup') { const v = pop(); if (effect(v) || /[.[]/.test(v.replace(/"(?:[^"\\]|\\.)*"|\d+\.\d+/g, ''))) { const t = `tmp${++tmp}`; if (effect(v)) spill(); out.push(`var ${t} = ${v};`); st.push(t, t); } else st.push(v, v); }
          else if (op === 'swap') { const y = pop(), x = pop(); if (effect(x) || effect(y)) { st.push(x); freeze(st.length - 1); st.push(y); freeze(st.length - 1); const y2 = pop(), x2 = pop(); st.push(y2, x2); } else st.push(y, x); }
          else if (op === 'pop') { const v = pop(); if (effect(v)) emit(v); }
          else if (op === 'findpropstrict' || op === 'findproperty' || op === 'finddef') { for (let z = this.runtime(a[0]); z > 0; z--) pop(); st.push('\u0001' + this.mn(a[0], false)); }
          else if (op === 'getlex') st.push(this.mn(a[0], false));
          else if (op === 'getproperty' || op === 'getsuper') { const x = prop(a[0]); st.push(op === 'getsuper' ? x.replace(/^this/, 'super') : x); }
          else if (op === 'getdescendants') { const x = pop(); st.push(`${P(x)}..${this.mn(a[0], false)}`); }
          else if (op === 'setproperty' || op === 'initproperty' || op === 'setsuper') { const v = pop(), x = prop(a[0]); emit(`${op === 'setsuper' ? x.replace(/^this/, 'super') : x} = ${v}`); }
          else if (op === 'deleteproperty') st.push(`delete ${prop(a[0])}`);
          else if (/^call(property|propvoid|proplex|super|supervoid)$/.test(op)) { const args = popn(a[1]); let x = prop(a[0]); if (op.startsWith('callsuper')) x = x.replace(/^this/, 'super'); const e = `${x}(${args.join(', ')})`; if (op.endsWith('void')) emit(e); else st.push(e); }
          else if (op === 'call') { const args = popn(a[0]), self = pop(), f = pop(); st.push(self === 'null' || self === 'this' || self.startsWith('\u0001') ? `${P(f)}(${args.join(', ')})` : `${P(f)}.call(${[self, ...args].join(', ')})`); }
          else if (op === 'callmethod' || op === 'callstatic') { const args = popn(a[1]), self = pop(); st.push(`${P(self)}.methode${a[0]}(${args.join(', ')})`); }
          else if (op === 'construct') { const args = popn(a[0]); st.push(`new ${P(pop())}(${args.join(', ')})`); }
          else if (op === 'constructprop') { const args = popn(a[1]); st.push(`new ${prop(a[0])}(${args.join(', ')})`); }
          else if (op === 'constructsuper') { const args = popn(a[0]); pop(); emit(`super(${args.join(', ')})`); }
          else if (op === 'applytype') { const args = popn(a[0]); st.push(`${pop()}.<${args.join(', ')}>`); }
          else if (op === 'newobject') { const l: string[] = []; for (let i = 0; i < a[0]; i++) { const v = pop(), k = pop(); l.unshift(`${/^"[A-Za-z_$][\w$]*"$/.test(k) ? k.slice(1, -1) : k}: ${v}`); } st.push(`{${l.join(', ')}}`); }
          else if (op === 'newarray') st.push(`[${popn(a[0]).join(', ')}]`);
          else if (op === 'newfunction') { const f = this.methods[a[0]]; st.push(f ? `${this.sig(f, '')} { /* méthode ${a[0]} */ }` : 'function () {}'); }
          else if (op === 'newactivation') st.push('activation'); else if (op === 'newcatch') st.push('portee_catch'); else if (op === 'newclass') { pop(); st.push(`class_${this.classes[a[0]]?.name ?? a[0]}`); }
          else if (op === 'getscopeobject') st.push(a[0] ? 'activation' : 'this'); else if (op === 'getglobalscope') st.push('global');
          else if (op === 'getslot') st.push(`${P(pop())}.slot${a[0]}`.replace(/^activation\.slot(\d+)$/, (_m, k) => this.#slot(b, Number(k)))); else if (op === 'setslot') { const v = pop(), x = pop(); emit(`${x === 'activation' ? this.#slot(b, a[0]) : `${P(x)}.slot${a[0]}`} = ${v}`); }
          else if (op === 'getglobalslot') st.push(`global.slot${a[0]}`); else if (op === 'setglobalslot') { const v = pop(); emit(`global.slot${a[0]} = ${v}`); }
          else if ((r = op.match(/^(convert|coerce)_([siudb])$/))) { const v = pop(), T: Record<string, string> = { s: 'String', i: 'int', u: 'uint', d: 'Number', b: 'Boolean' }; st.push((r[2] === 'i' && /^-?\d+$/.test(v)) || (r[2] === 'b' && /^(true|false)$| (==|!=|===|!==|<|>|<=|>=|&&|\|\||is|in) |^!/.test(v)) || (r[2] === 's' && /^"/.test(v)) || (r[2] === 'd' && /^-?[\d.]+$/.test(v)) || (r[2] === 'u' && /^\d+$/.test(v)) ? v : `${T[r[2]]}(${v})`); }
          else if (op === 'astype') st.push(`${P(pop())} as ${this.mn(a[0], false)}`); else if (op === 'astypelate') bin('as'); else if (op === 'istype') st.push(`${P(pop())} is ${this.mn(a[0], false)}`); else if (op === 'istypelate') bin('is'); else if (op === 'instanceof') bin('instanceof'); else if (op === 'in') bin('in');
          else if ((r = op.match(/^(add|subtract|multiply)(_i)?$/))) bin({ add: '+', subtract: '-', multiply: '*' }[r[1] as 'add']); else if (op === 'divide') bin('/'); else if (op === 'modulo') bin('%'); else if (op === 'lshift') bin('<<'); else if (op === 'rshift') bin('>>'); else if (op === 'urshift') bin('>>>'); else if (op === 'bitand') bin('&'); else if (op === 'bitor') bin('|'); else if (op === 'bitxor') bin('^');
          else if (op === 'equals') bin('=='); else if (op === 'strictequals') bin('==='); else if (op === 'lessthan') bin('<'); else if (op === 'lessequals') bin('<='); else if (op === 'greaterthan') bin('>'); else if (op === 'greaterequals') bin('>=');
          else if (/^negate/.test(op)) st.push(`-${P(pop())}`); else if (/^increment/.test(op)) st.push(`${P(pop())} + 1`); else if (/^decrement/.test(op)) st.push(`${P(pop())} - 1`); else if (op === 'not') st.push(`!${P(pop())}`); else if (op === 'bitnot') st.push(`~${P(pop())}`); else if (op === 'typeof') st.push(`typeof ${P(pop())}`);
          else if (/^inclocal/.test(op)) set(a[0], `${loc(a[0])} + 1`); else if (/^declocal/.test(op)) set(a[0], `${loc(a[0])} - 1`);
          else if (op === 'hasnext2') st.push(`suivant(${loc(a[0])}, ${loc(a[1])})`); else if (op === 'nextname' || op === 'nextvalue' || op === 'hasnext') { const i = pop(), o = pop(); st.push(`${op === 'nextname' ? 'cle' : op === 'nextvalue' ? 'valeur' : 'suivant'}(${o}, ${i})`); }
          else if (/^l[if]\d+$/.test(op)) st.push(`memoire.${op}(${pop()})`); else if (/^s[if]\d+$/.test(op)) { const x = pop(), v = pop(); emit(`memoire.${op}(${x}, ${v})`); } else if (/^sxi/.test(op)) st.push(`${op}(${pop()})`);
          else if (op === 'returnvoid') { out.push('return;'); term = { k: 'end' }; } else if (op === 'returnvalue') { const v = pop(); for (let k = 0; k < st.length; k++) if (effect(st[k])) freeze(k); out.push(`return ${v};`); term = { k: 'end' }; } else if (op === 'throw') { out.push(`throw ${pop()};`); term = { k: 'end' }; }
          else if (op === 'jump') { carry([a[0]]); term = { k: 'goto', to: a[0] }; }
          else if ((r = op.match(/^if(true|false|n?lt|n?le|n?gt|n?ge|eq|ne|stricteq|strictne)$/))) { let c: string; if (r[1] === 'true') c = pop(); else if (r[1] === 'false') { const v = pop(); c = /^!/.test(v) && !/ /.test(v) ? v.slice(1) : `!${P(v)}`; } else { const y = pop(), x = pop(), O: Record<string, string> = { lt: '<', le: '<=', gt: '>', ge: '>=', eq: '==', ne: '!=', stricteq: '===', strictne: '!==' }; c = r[1][0] === 'n' && r[1] !== 'ne' ? `!(${P(x)} ${O[r[1].slice(1)]} ${P(y)})` : `${P(x)} ${O[r[1]]} ${P(y)}`; } carry([a[0], next]); term = { k: 'if', cond: c, then: a[0], else: next }; }
          else if (op === 'lookupswitch') { const v = pop(); carry(a); const g = new Map<number, string[]>(); a.slice(1).forEach((t, i) => { if (t !== a[0]) g.set(t, [...(g.get(t) ?? []), String(i)]); }); term = { k: 'switch', expr: v, cases: [...g].map(([t, labels]) => ({ labels, to: t })), def: a[0] }; }
          else if (op === 'pushwith') out.push(`// with (${pop()})`); else if (op === 'dxns' || op === 'dxnslate') out.push(`default xml namespace = ${op === 'dxns' ? L[q].text : pop()};`); else if (op === 'esc_xelem' || op === 'esc_xattr') st.push(`${op}(${pop()})`);
          else out.push(`// ${op} ${L[q].text}`);
        }
        if (st.length && term.k === 'goto' && L[to - 1]?.op !== 'jump') carry([term.to]);
        blocks.set(starts[s], { id: starts[s], stmts: out.map((x) => x.replace(/\u0001/g, '')), term: term.k === 'if' ? { ...term, cond: term.cond.replace(/\u0001/g, '') } : term.k === 'switch' ? { ...term, expr: term.expr.replace(/\u0001/g, '') } : term });
      }
    }
    const tries: TryRegion[] = b.ex.map((e) => ({ start: e.from, blocks: new Set(starts.filter((x) => x >= e.from && x < e.to)), handlers: [{ head: `catch (e:${this.mn(e.type, false)})`, block: e.target }] })).filter((t) => blocks.has(t.start));
    const body = structure(blocks, 0, tries, { temps: /^s\d+_\d+$/, labels: true }).map((l) => l.replace(/^(\s*)([\w.]+) = \2 ([+-]) 1;$/, '$1$2$3$3;'));
    if (body[body.length - 1] === 'return;') body.pop();
    return [...(declared.size ? [`var ${[...declared].join(', ')};`] : []), ...body];
  }
  #slot(b: ABody, k: number): string { const t = b.traits.find((x) => (x.kind === 0 || x.kind === 6) && x.a === k); return t ? this.mn(t.name, false) : `activation.slot${k}`; }
  classSource(c: AClass): string {
    const i = c.name.lastIndexOf('.'), pkg = i > 0 ? c.name.slice(0, i) : '', nm = i > 0 ? c.name.slice(i + 1) : c.name, ac = (t: ATrait) => { const m = this.mns[t.name], k = m?.ns ? this.nss[m.ns]?.k : 0; return k === 5 ? 'private ' : k === 0x18 || k === 0x1a ? 'protected ' : k === 0x17 ? 'internal ' : 'public '; };
    const tr = (t: ATrait, st: boolean): string => { const n = this.mn(t.name, false), pre = `${t.attr & 2 ? 'override ' : ''}${ac(t)}${st ? 'static ' : ''}${t.attr & 1 ? 'final ' : ''}`; if (t.kind === 0 || t.kind === 6) return `        ${pre}${t.kind === 6 ? 'const' : 'var'} ${n}:${this.mn(t.b, false)}${t.c ? ` = ${this.value(t.c, t.vk!)}` : ''};`; if (t.kind >= 1 && t.kind <= 3) { const m = this.methods[t.b]; return m ? `        ${pre}${this.sig(m, `${t.kind === 2 ? 'get ' : t.kind === 3 ? 'set ' : ''}${n}`)}${m.body ? `\n        {\n${this.source(m, '            ')}\n        }` : ';'}` : ''; } return `        // ${n}`; };
    const ctor = this.methods[c.init], ci = this.methods[c.cinit], iface = !!(c.flags & 4);
    return `package ${pkg}\n{\n    public ${c.flags & 2 ? 'final ' : ''}${c.flags & 1 ? '' : 'dynamic '}${iface ? 'interface' : 'class'} ${nm}${c.base !== '*' && c.base !== 'Object' && !iface ? ` extends ${c.base}` : ''}${c.iface.length ? ` ${iface ? 'extends' : 'implements'} ${c.iface.join(', ')}` : ''}\n    {\n${[...c.statics.map((t) => tr(t, true)), ...c.traits.filter((t) => t.kind === 0 || t.kind === 6).map((t) => tr(t, false)), ...(ci?.body && this.source(ci, '').trim().replace(/^return;$/, '') ? [`        // initialisation de la classe\n        {\n${this.source(ci, '            ')}\n        }`] : []), ...(ctor?.body && !iface ? [`        public ${this.sig(ctor, nm).replace(/:\S+$/, '')}\n        {\n${this.source(ctor, '            ')}\n        }`] : []), ...c.traits.filter((t) => t.kind !== 0 && t.kind !== 6).map((t) => tr(t, false))].join('\n\n')}\n    }\n}\n`;
  }
}
const nameOk = (n?: string): string => (n && /^[A-Za-z_$][\w$]*$/.test(n) ? n : '');
const balanced = (s: string) => { let d = 0; for (const c of s) { if (c === '(') d++; else if (c === ')' && --d < 0) return false; } return d === 0; };
