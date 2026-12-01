// Analyse complète du format Mach-O (macOS, iOS) : universel, dyld, Objective-C, Swift, signature.
import { Bin, hex, entropy, sha256 } from '../util/bin.ts';
import { parseEhFrame, type FdeRange } from './elf.ts';
import { pkcs7Summary } from './asn1.ts';

export interface MSection { name: string; seg: string; addr: number; size: number; off: number; flags: number; type: number; reserved1: number; reserved2: number; entropy: number }
export interface MSegment { name: string; vmaddr: number; vmsize: number; off: number; fsize: number; init: number; max: number; sections: MSection[] }
export interface MSymbol { name: string; value: number; type: number; sect: number; desc: number; ext: boolean }
export interface MBind { addr: number; name: string; lib: string; weak: boolean; lazy: boolean; addend: number }
export interface MachO {
  arch: string; cputype: number; cpusub: number; is64: boolean; le: boolean; fileType: string; flags: string[]; base: number;
  segments: MSegment[]; sections: MSection[]; symbols: MSymbol[]; exports: { name: string; addr: number; reexport?: string }[]; binds: MBind[]; rebases: { addr: number; target: number }[];
  dylibs: { name: string; kind: string; version: string; compat: string }[]; rpaths: string[]; id: string; uuid: string; minos: string; sdk: string; platform: string; source: string; entry?: number; encrypted: any | null;
  functionStarts: number[]; codeSign: any | null; fdes: FdeRange[]; objc: ObjcInfo; commands: { cmd: string; size: number }[]; dylinker: string; warnings: string[]; stubs: Map<number, string>; vaToOff(va: number): number; initFuncs: number[]; swift: boolean;
  /** LC_DATA_IN_CODE : plages de données au milieu du code (décalage depuis l'en-tête, longueur, nature) */
  dataInCode: { off: number; length: number; kind: number }[];
  /** Emplacement des tables de __LINKEDIT lues (débuts de fonctions, données dans le code) et nombre de commandes vues */
  linkTables: { fstarts?: { off: number; size: number; count: number; truncated: boolean }; dic?: { off: number; size: number; count: number } };
}
export interface ObjcMethod { name: string; types: string; imp: number; cls: boolean }
export interface ObjcClass { name: string; addr: number; super: string; methods: ObjcMethod[]; protocols: string[]; ivars: { name: string; type: string; off: number }[]; props: { name: string; attrs: string }[]; category?: string; swift: boolean }
export interface ObjcInfo { classes: ObjcClass[]; protocols: { name: string; methods: string[] }[]; selrefs: { addr: number; name: string }[]; classrefs: { addr: number; name: string }[] }

const CPU: Record<number, string> = { 7: 'x86', 0x01000007: 'x86_64', 12: 'arm', 0x0100000c: 'arm64', 0x0200000c: 'arm64_32', 18: 'ppc', 0x01000012: 'ppc64', 6: 'm68k', 14: 'sparc' };
const FT: Record<number, string> = { 1: 'OBJECT', 2: 'EXECUTE', 3: 'FVMLIB', 4: 'CORE', 5: 'PRELOAD', 6: 'DYLIB', 7: 'DYLINKER', 8: 'BUNDLE', 9: 'DYLIB_STUB', 10: 'DSYM', 11: 'KEXT_BUNDLE', 12: 'FILESET' };
const MF: [number, string][] = [[1, 'NOUNDEFS'], [4, 'DYLDLINK'], [0x80, 'TWOLEVEL'], [0x2000, 'SUBSECTIONS_VIA_SYMBOLS'], [0x8000, 'WEAK_DEFINES'], [0x10000, 'BINDS_TO_WEAK'], [0x20000, 'ALLOW_STACK_EXECUTION'], [0x40000, 'ROOT_SAFE'], [0x200000, 'PIE'], [0x800000, 'HAS_TLV_DESCRIPTORS'], [0x1000000, 'NO_HEAP_EXECUTION'], [0x2000000, 'APP_EXTENSION_SAFE'], [0x80000000, 'DYLIB_IN_CACHE']];
const LC: Record<number, string> = { 1: 'SEGMENT', 2: 'SYMTAB', 4: 'THREAD', 5: 'UNIXTHREAD', 0xb: 'DYSYMTAB', 0xc: 'LOAD_DYLIB', 0xd: 'ID_DYLIB', 0xe: 'LOAD_DYLINKER', 0xf: 'ID_DYLINKER', 0x11: 'ROUTINES', 0x19: 'SEGMENT_64', 0x1a: 'ROUTINES_64', 0x1b: 'UUID', 0x1d: 'CODE_SIGNATURE', 0x1e: 'SEGMENT_SPLIT_INFO', 0x20: 'LAZY_LOAD_DYLIB', 0x21: 'ENCRYPTION_INFO', 0x22: 'DYLD_INFO', 0x24: 'VERSION_MIN_MACOSX', 0x25: 'VERSION_MIN_IPHONEOS', 0x26: 'FUNCTION_STARTS', 0x29: 'DATA_IN_CODE', 0x2a: 'SOURCE_VERSION', 0x2b: 'DYLIB_CODE_SIGN_DRS', 0x2c: 'ENCRYPTION_INFO_64', 0x2d: 'LINKER_OPTION', 0x2e: 'LINKER_OPTIMIZATION_HINT', 0x2f: 'VERSION_MIN_TVOS', 0x30: 'VERSION_MIN_WATCHOS', 0x31: 'NOTE', 0x32: 'BUILD_VERSION', 0x80000018: 'LOAD_WEAK_DYLIB', 0x8000001c: 'RPATH', 0x8000001f: 'REEXPORT_DYLIB', 0x80000022: 'DYLD_INFO_ONLY', 0x80000023: 'LOAD_UPWARD_DYLIB', 0x80000028: 'MAIN', 0x80000033: 'DYLD_EXPORTS_TRIE', 0x80000034: 'DYLD_CHAINED_FIXUPS', 0x80000035: 'FILESET_ENTRY' };
const PLAT = ['?', 'macOS', 'iOS', 'tvOS', 'watchOS', 'bridgeOS', 'Mac Catalyst', 'iOS Simulator', 'tvOS Simulator', 'watchOS Simulator', 'DriverKit', 'visionOS', 'visionOS Simulator'];
const ver = (v: number) => `${v >>> 16}.${(v >>> 8) & 0xff}.${v & 0xff}`;

export function isMacho(b: Uint8Array): boolean {
  if (b.length < 28) return false;
  const m = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  return [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(m) || (isFat(b) && true);
}
export function isFat(b: Uint8Array): boolean {
  if (b.length < 8) return false;
  const m = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  const n = ((b[4] << 24) | (b[5] << 16) | (b[6] << 8) | b[7]) >>> 0;
  return (m === 0xcafebabe || m === 0xcafebabf) && n > 0 && n < 20; // évite les .class Java (version ≥ 45)
}
export function fatSlices(data: Uint8Array): { arch: string; cputype: number; cpusub: number; off: number; size: number }[] {
  const b = new Bin(data, false), is64 = b.u32(0) === 0xcafebabf, n = b.u32(4), out = [];
  for (let i = 0; i < n; i++) {
    const o = 8 + i * (is64 ? 32 : 20), c = b.u32(o), s = b.u32(o + 4) & 0xffffff;
    // Variantes nommées comme lipo : arm64e, x86_64h (Haswell), armv7/armv7s/armv7k…
    const arm32: Record<number, string> = { 5: 'armv4t', 6: 'armv6', 7: 'armv5', 9: 'armv7', 10: 'armv7f', 11: 'armv7s', 12: 'armv7k', 14: 'armv6m', 15: 'armv7m', 16: 'armv7em' };
    const arch = c === 0x0100000c && s === 2 ? 'arm64e' : c === 0x01000007 && s === 8 ? 'x86_64h' : c === 12 && arm32[s] ? arm32[s] : CPU[c] ?? hex(c);
    out.push({ arch, cputype: c, cpusub: s, off: is64 ? b.n64(o + 8) : b.u32(o + 8), size: is64 ? b.n64(o + 16) : b.u32(o + 12) });
  }
  return out;
}

export function parseMacho(data: Uint8Array, opts: { entropies?: boolean; objc?: boolean } = {}): MachO {
  const m0 = new Bin(data, false).u32(0), le = m0 === 0xcefaedfe || m0 === 0xcffaedfe, is64 = m0 === 0xfeedfacf || m0 === 0xcffaedfe;
  const b = new Bin(data, le), warnings: string[] = [];
  const guard = <T>(what: string, f: () => T, d: T): T => { try { return f(); } catch (e: any) { warnings.push(`${what} : ${e.message}`); return d; } };
  const cputype = b.u32(4), cpusub = b.u32(8) & 0xffffff, ft = b.u32(12), ncmds = b.u32(16), fl = b.u32(24), P = is64 ? 8 : 4;
  const r: MachO = {
    arch: (CPU[cputype] ?? hex(cputype)) + (cputype === 0x0100000c && cpusub === 2 ? 'e' : ''), cputype, cpusub, is64, le, fileType: FT[ft] ?? hex(ft), flags: MF.filter(([m]) => fl & m).map((x) => x[1]), base: 0,
    segments: [], sections: [], symbols: [], exports: [], binds: [], rebases: [], dylibs: [], rpaths: [], id: '', uuid: '', minos: '', sdk: '', platform: '', source: '', encrypted: null, functionStarts: [], dataInCode: [], linkTables: {}, codeSign: null, fdes: [],
    objc: { classes: [], protocols: [], selrefs: [], classrefs: [] }, commands: [], dylinker: '', warnings, stubs: new Map(), vaToOff: () => -1, initFuncs: [], swift: false,
  };
  let symtab: any, dysym: any, dyldInfo: any, trie: any, chained: any, fstarts: any, dic: any, sig: any, entryOff: number | undefined, nfs = 0, ndic = 0;
  let p = is64 ? 32 : 28;
  for (let i = 0; i < Math.min(ncmds, 4096); i++) {
    if (!b.has(p, 8)) { warnings.push('Commandes de chargement tronquées'); break; }
    const cmd = b.u32(p), size = b.u32(p + 4);
    if (size < 8) break;
    r.commands.push({ cmd: LC[cmd] ?? hex(cmd), size });
    const c = p;
    guard(LC[cmd] ?? hex(cmd), () => {
      switch (cmd) {
        case 1: case 0x19: {
          const s64 = cmd === 0x19, q = s64 ? 8 : 4;
          const seg: MSegment = { name: b.fixstr(c + 8, 16), vmaddr: b.ptr(c + 24, q), vmsize: b.ptr(c + 24 + q, q), off: b.ptr(c + 24 + 2 * q, q), fsize: b.ptr(c + 24 + 3 * q, q), max: b.u32(c + 24 + 4 * q), init: b.u32(c + 28 + 4 * q), sections: [] };
          const ns = b.u32(c + 32 + 4 * q), ss = s64 ? 80 : 68, room = Math.max(0, Math.floor((size - 40 - 4 * q) / ss));
          // Les sections tiennent dans leur commande : un nombre abîmé ne fait pas lire tout le fichier comme des sections
          if (ns > room) warnings.push(`segment ${seg.name} : ${ns} sections annoncées, ${room} tiennent dans la commande`);
          for (let k = 0, o = c + 40 + 4 * q; k < Math.min(ns, room) && b.has(o, ss); k++, o += ss) {
            const f = b.u32(o + (s64 ? 64 : 56));
            const sec: MSection = { name: b.fixstr(o, 16), seg: b.fixstr(o + 16, 16), addr: b.ptr(o + 32, q), size: b.ptr(o + 32 + q, q), off: b.u32(o + 32 + 2 * q), flags: f, type: f & 0xff, reserved1: b.u32(o + (s64 ? 68 : 60)), reserved2: b.u32(o + (s64 ? 72 : 64)), entropy: 0 };
            if (opts.entropies !== false && (f & 0xff) !== 1 && sec.off) sec.entropy = entropy(b.slice(sec.off, Math.min(sec.size, 8 << 20)));
            seg.sections.push(sec);
            r.sections.push(sec);
          }
          // Taille abîmée : une section ne déborde ni sur la suivante ni hors de son segment (sinon des données
          // seraient prises pour du code, ou la section avalerait ses voisines)
          const sorted = [...seg.sections].sort((x, y) => x.addr - y.addr), segEnd = seg.vmaddr + seg.vmsize;
          sorted.forEach((sec, k) => {
            const lim = Math.min(k + 1 < sorted.length ? sorted[k + 1].addr : segEnd, segEnd) - sec.addr;
            if (seg.vmsize && lim >= 0 && sec.size > lim) { warnings.push(`section ${sec.seg}.${sec.name} : taille 0x${sec.size.toString(16)} ramenée à 0x${lim.toString(16)} (elle débordait)`); sec.size = lim; }
          });
          r.segments.push(seg);
          break;
        }
        case 2: symtab = { symoff: b.u32(c + 8), n: b.u32(c + 12), stroff: b.u32(c + 16) }; break;
        case 0xb: dysym = { indoff: b.u32(c + 56), nind: b.u32(c + 60) }; break;
        case 0xc: case 0x20: case 0x80000018: case 0x8000001f: case 0x80000023: r.dylibs.push({ name: b.cstr(c + b.u32(c + 8), size), kind: cmd === 0xc ? 'normal' : cmd === 0x80000018 ? 'faible' : cmd === 0x8000001f ? 'réexportée' : cmd === 0x20 ? 'paresseuse' : 'ascendante', version: ver(b.u32(c + 16)), compat: ver(b.u32(c + 20)) }); break;
        case 0xd: r.id = b.cstr(c + b.u32(c + 8), size); break;
        case 0xe: r.dylinker = b.cstr(c + b.u32(c + 8), size); break;
        case 0x1b: r.uuid = b.slice(c + 8, 16).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5').toUpperCase(); break;
        case 0x1d: sig = { off: b.u32(c + 8), size: b.u32(c + 12) }; break;
        case 0x21: case 0x2c: r.encrypted = { offset: b.u32(c + 8), size: b.u32(c + 12), cryptid: b.u32(c + 16) }; break;
        case 0x22: case 0x80000022: dyldInfo = { rebase: [b.u32(c + 8), b.u32(c + 12)], bind: [b.u32(c + 16), b.u32(c + 20)], weak: [b.u32(c + 24), b.u32(c + 28)], lazy: [b.u32(c + 32), b.u32(c + 36)], exp: [b.u32(c + 40), b.u32(c + 44)] }; break;
        case 0x24: case 0x25: case 0x2f: case 0x30: r.platform = { 0x24: 'macOS', 0x25: 'iOS', 0x2f: 'tvOS', 0x30: 'watchOS' }[cmd as 0x24]!; r.minos = ver(b.u32(c + 8)); r.sdk = ver(b.u32(c + 12)); break;
        case 0x26: nfs++; fstarts ??= { off: b.u32(c + 8), size: b.u32(c + 12) }; break;
        case 0x29: ndic++; dic ??= { off: b.u32(c + 8), size: b.u32(c + 12) }; break;
        case 0x2a: { const v = b.u64(c + 8); r.source = `${v >> 40n}.${(v >> 30n) & 0x3ffn}.${(v >> 20n) & 0x3ffn}`; break; }
        case 0x32: r.platform = PLAT[b.u32(c + 8)] ?? `#${b.u32(c + 8)}`; r.minos = ver(b.u32(c + 12)); r.sdk = ver(b.u32(c + 16)); break;
        case 0x8000001c: r.rpaths.push(b.cstr(c + b.u32(c + 8), size)); break;
        case 0x80000028: entryOff = b.n64(c + 8); break;
        case 5: { // état initial des registres
          const flavor = b.u32(c + 8);
          if (cputype === 0x01000007 && flavor === 4) r.entry = b.n64(c + 16 + 16 * 8);
          else if (cputype === 7) r.entry = b.u32(c + 16 + 10 * 4);
          else if (cputype === 0x0100000c) r.entry = b.n64(c + 16 + 32 * 8);
          else if (cputype === 12) r.entry = b.u32(c + 16 + 15 * 4);
          break;
        }
        case 0x80000033: trie = { off: b.u32(c + 8), size: b.u32(c + 12) }; break;
        case 0x80000034: chained = { off: b.u32(c + 8), size: b.u32(c + 12) }; break;
      }
    }, undefined);
    p += size;
  }
  const text = r.segments.find((s) => s.name === '__TEXT') ?? r.segments.find((s) => s.off === 0 && s.fsize);
  r.base = text?.vmaddr ?? 0;
  if (entryOff !== undefined) r.entry = r.base + entryOff;
  const vaToOff = (r.vaToOff = (va: number): number => { for (const s of r.segments) if (va >= s.vmaddr && va < s.vmaddr + s.fsize) return s.off + va - s.vmaddr; return -1; });
  // Symboles
  guard('symboles', () => {
    if (!symtab) return;
    for (let i = 0; i < Math.min(symtab.n, 4_000_000); i++) {
      const o = symtab.symoff + i * (is64 ? 16 : 12);
      if (!b.has(o, is64 ? 16 : 12)) break;
      const t = b.u8(o + 4);
      r.symbols.push({ name: b.cstr(symtab.stroff + b.u32(o), 8192, 'utf8'), type: t, sect: b.u8(o + 5), desc: b.u16(o + 6), value: is64 ? b.n64(o + 8) : b.u32(o + 8), ext: !!(t & 1) });
    }
  }, undefined);
  const libName = (o: number) => (o === 0 ? 'self' : o === -1 ? 'main' : o === -2 ? 'flat' : o === -3 ? 'weak' : r.dylibs[o - 1]?.name.split('/').pop() ?? `#${o}`);
  // Opcodes dyld classiques
  const bindOps = (off: number, size: number, lazy: boolean, weakT: boolean) => {
    let q = off, seg = 0, so = 0, name = '', ord = 0, add = 0, weak = weakT;
    const emit = () => { const s = r.segments[seg]; if (s && r.binds.length < 1_000_000) r.binds.push({ addr: s.vmaddr + so, name, lib: libName(ord), weak, lazy, addend: add }); so += P; };
    const ul = () => { const [v, n] = b.uleb(q); q = n; return v; };
    while (q < off + size) {
      const x = b.u8(q++), im = x & 0xf;
      switch (x & 0xf0) {
        case 0: if (!lazy) return; break;
        case 0x10: ord = im; break;
        case 0x20: ord = ul(); break;
        case 0x30: ord = im ? im - 16 : 0; break;
        case 0x40: weak = weakT || !!(im & 1); name = b.cstr(q, 8192, 'utf8'); q += Buffer.byteLength(name) + 1; break;
        case 0x50: break;
        case 0x60: { const [v, n] = b.sleb(q); add = v; q = n; break; }
        case 0x70: seg = im; so = ul(); break;
        case 0x80: { const [v, n] = b.uleb(q); q = n; so = Number(BigInt.asUintN(64, BigInt(so) + BigInt.asIntN(64, BigInt(Math.trunc(v))))); if (so > 2 ** 52) so -= 2 ** 64; break; }
        case 0x90: emit(); break;
        case 0xa0: emit(); so += ul(); if (so > 2 ** 52) so -= 2 ** 64; break;
        case 0xb0: emit(); so += im * P; break;
        case 0xc0: { const n = ul(), sk = ul(); for (let k = 0; k < n && k < 1e6; k++) { emit(); so += sk; } break; }
        default: return;
      }
    }
  };
  guard('liaisons dyld', () => {
    if (!dyldInfo) return;
    bindOps(dyldInfo.bind[0], dyldInfo.bind[1], false, false);
    bindOps(dyldInfo.weak[0], dyldInfo.weak[1], false, true);
    bindOps(dyldInfo.lazy[0], dyldInfo.lazy[1], true, false);
    if (dyldInfo.exp[1]) trie ??= { off: dyldInfo.exp[0], size: dyldInfo.exp[1] };
  }, undefined);
  // Rebase dyld classique
  guard('rebase', () => {
    if (!dyldInfo?.rebase[1]) return;
    let q = dyldInfo.rebase[0], seg = 0, so = 0;
    const end = q + dyldInfo.rebase[1];
    const ul = () => { const [v, n] = b.uleb(q); q = n; return v; };
    const emit = () => { const s = r.segments[seg]; if (s) { const a = s.vmaddr + so, o = vaToOff(a); if (o >= 0) r.rebases.push({ addr: a, target: b.ptr(o, P) }); } so += P; };
    while (q < end) {
      const x = b.u8(q++), im = x & 0xf;
      switch (x & 0xf0) {
        case 0: return;
        case 0x10: break;
        case 0x20: seg = im; so = ul(); break;
        case 0x30: so += ul(); break;
        case 0x40: so += im * P; break;
        case 0x50: for (let k = 0; k < im; k++) emit(); break;
        case 0x60: { const n = ul(); for (let k = 0; k < n && k < 1e7; k++) emit(); break; }
        case 0x70: emit(); so += ul(); break;
        case 0x80: { const n = ul(), sk = ul(); for (let k = 0; k < n && k < 1e7; k++) { emit(); so += sk; } break; }
      }
    }
  }, undefined);
  // Corrections chaînées (macOS 12+, iOS 15+)
  guard('corrections chaînées', () => {
    if (!chained) return;
    const o = chained.off, starts = o + b.u32(o + 4), impOff = o + b.u32(o + 8), symOff = o + b.u32(o + 12), nimp = b.u32(o + 16), fmt = b.u32(o + 20);
    const imps: { name: string; ord: number; weak: boolean; add: number }[] = [];
    for (let i = 0; i < nimp; i++) {
      if (fmt === 1) { const v = b.u32(impOff + i * 4); imps.push({ ord: (v & 0xff) > 0xf0 ? (v & 0xff) - 256 : v & 0xff, weak: !!((v >> 8) & 1), name: b.cstr(symOff + (v >>> 9), 8192, 'utf8'), add: 0 }); }
      else if (fmt === 2) { const v = b.u32(impOff + i * 8); imps.push({ ord: (v & 0xff) > 0xf0 ? (v & 0xff) - 256 : v & 0xff, weak: !!((v >> 8) & 1), name: b.cstr(symOff + (v >>> 9), 8192, 'utf8'), add: b.i32(impOff + i * 8 + 4) }); }
      else { const v = b.u64(impOff + i * 16); imps.push({ ord: Number(v & 0xffffn), weak: !!((v >> 16n) & 1n), name: b.cstr(symOff + Number(v >> 32n), 8192, 'utf8'), add: Number(b.i64(impOff + i * 16 + 8)) }); }
    }
    const nseg = b.u32(starts);
    for (let s = 0; s < nseg; s++) {
      const so = b.u32(starts + 4 + s * 4);
      if (!so) continue;
      const ss = starts + so, psize = b.u16(ss + 4), pf = b.u16(ss + 6), segOff = b.n64(ss + 8), npages = b.u16(ss + 20);
      for (let pg = 0; pg < npages; pg++) {
        const st = b.u16(ss + 22 + pg * 2);
        if (st === 0xffff) continue;
        let a = r.base + segOff + pg * psize + (st & 0x7fff);
        for (let guardN = 0; guardN < 100000; guardN++) {
          const fo = vaToOff(a);
          if (fo < 0 || !b.has(fo, 8)) break;
          let next = 0, stride = 4;
          if (pf === 1 || pf === 9 || pf === 12 || pf === 10 || pf === 7) { // arm64e
            const v = b.u64(fo), auth = v >> 63n, bind = (v >> 62n) & 1n;
            stride = pf === 7 || pf === 10 ? 4 : 8;
            next = Number((v >> 51n) & 0x7ffn);
            if (bind) { const im = imps[Number(v & (pf === 12 ? 0xffffffn : 0xffffn))]; if (im) r.binds.push({ addr: a, name: im.name, lib: libName(im.ord), weak: im.weak, lazy: false, addend: im.add }); }
            else r.rebases.push({ addr: a, target: auth ? r.base + Number(v & 0xffffffffn) : pf === 1 ? Number(v & 0x7ffffffffffn) : r.base + Number(v & 0x7ffffffffffn) });
          } else if (pf === 2 || pf === 6) { // 64 bits
            const v = b.u64(fo);
            next = Number((v >> 51n) & 0xfffn);
            if (v >> 63n) { const im = imps[Number(v & 0xffffffn)]; if (im) r.binds.push({ addr: a, name: im.name, lib: libName(im.ord), weak: im.weak, lazy: false, addend: im.add + Number((v >> 24n) & 0xffn) }); }
            else { const t = Number(v & 0xfffffffffn); r.rebases.push({ addr: a, target: pf === 6 ? r.base + t : t }); }
          } else if (pf === 3) { // 32 bits
            const v = b.u32(fo);
            next = (v >>> 26) & 0x1f;
            if (v >>> 31) { const im = imps[v & 0xfffff]; if (im) r.binds.push({ addr: a, name: im.name, lib: libName(im.ord), weak: im.weak, lazy: false, addend: im.add }); }
            else r.rebases.push({ addr: a, target: v & 0x3ffffff });
          } else break;
          if (!next) break;
          a += next * stride;
        }
      }
    }
  }, undefined);
  // Arbre des exports
  guard('exports', () => {
    if (!trie?.size) return;
    const end = trie.off + trie.size;
    const walk = (o: number, prefix: string, depth: number) => {
      if (depth > 200 || o >= end || r.exports.length > 1_000_000) return;
      let [ts, q] = b.uleb(o);
      const kids = q + ts;
      if (ts) {
        const [f, q2] = b.uleb(q);
        if (f & 8) { const [, q3] = b.uleb(q2); r.exports.push({ name: prefix, addr: 0, reexport: b.cstr(q3) || prefix }); }
        else { const [a] = b.uleb(q2); r.exports.push({ name: prefix, addr: r.base + a }); }
      }
      q = kids;
      const n = b.u8(q++);
      for (let i = 0; i < n; i++) { const s = b.cstr(q, 4096, 'utf8'); q += Buffer.byteLength(s) + 1; const [off, nq] = b.uleb(q); q = nq; walk(trie.off + off, prefix + s, depth + 1); }
    };
    walk(trie.off, '', 0);
  }, undefined);
  // Débuts de fonctions
  guard('function starts', () => {
    if (!fstarts) return;
    let a = r.base, q = fstarts.off, truncated = false;
    const end = Math.min(fstarts.off + fstarts.size, b.length);
    while (q < end) { if (!b.has(q, 1)) { truncated = true; break; } const [d, n] = b.uleb(q); if (n > end) { truncated = true; break; } q = n; if (!d) break; a += d; r.functionStarts.push(a); }
    r.linkTables.fstarts = { off: fstarts.off, size: fstarts.size, count: nfs, truncated: truncated || fstarts.off + fstarts.size > b.length };
  }, undefined);
  // Données dans le code (LC_DATA_IN_CODE) : décalage depuis l'en-tête (u32), longueur (u16), nature (u16)
  guard('data in code', () => {
    if (!dic) return;
    r.linkTables.dic = { off: dic.off, size: dic.size, count: ndic };
    for (let q = dic.off; q + 8 <= dic.off + dic.size && b.has(q, 8); q += 8) r.dataInCode.push({ off: b.u32(q), length: b.u16(q + 4), kind: b.u16(q + 6) });
  }, undefined);
  // Talons (stubs) via la table indirecte
  guard('talons', () => {
    if (!dysym) return;
    const bound = new Set(r.binds.map((x) => x.addr));
    for (const s of r.sections) {
      const sz = s.type === 8 ? s.reserved2 : s.type === 6 || s.type === 7 ? P : 0;
      if (!sz) continue;
      // Autant d'entrées que la section en contient, sans dépasser la table indirecte (taille abîmée : pas de boucle sans fin)
      const n = Math.min(Math.floor(s.size / sz), Math.max(0, dysym.nind - s.reserved1));
      for (let i = 0; i < n; i++) {
        const at = dysym.indoff + (s.reserved1 + i) * 4;
        if (!b.has(at, 4)) break;
        const idx = b.u32(at);
        if (idx & 0xc0000000) continue;
        const sy = r.symbols[idx];
        if (!sy) continue;
        const addr = s.addr + i * sz;
        if (s.type === 8) r.stubs.set(addr, sy.name);
        else if (!bound.has(addr)) { bound.add(addr); r.binds.push({ addr, name: sy.name, lib: '', weak: false, lazy: s.type === 7, addend: 0 }); }
      }
    }
  }, undefined);
  const ro = new Map(r.rebases.map((x) => [x.addr, x.target]));
  const bindAt = new Map(r.binds.map((x) => [x.addr, x.name]));
  const ptrAt = (va: number): number => { const t = ro.get(va); if (t !== undefined) return t; const o = vaToOff(va); return o >= 0 && b.has(o, P) ? b.ptr(o, P) : 0; };
  guard('initialiseurs', () => {
    for (const s of r.sections) {
      // Pas plus d'entrées que d'octets présents dans le fichier (taille de section abîmée : pas de boucle sans fin)
      const bytes = Math.min(s.size, Math.max(0, b.length - s.off));
      if (s.type === 9) for (let i = 0; i < Math.floor(bytes / P); i++) { const a = ptrAt(s.addr + i * P); if (a) r.initFuncs.push(a); }
      if (s.type === 0x16) for (let i = 0; i < Math.floor(bytes / 4); i++) r.initFuncs.push(r.base + b.u32(s.off + i * 4));
    }
  }, undefined);
  guard('eh_frame', () => { const s = r.sections.find((x) => x.name === '__eh_frame'); if (s) r.fdes = parseEhFrame(b, s.off, s.size, s.addr, is64); }, undefined);
  guard('signature', () => { if (sig) r.codeSign = parseCodeSign(data.subarray(sig.off, sig.off + sig.size)); }, undefined);
  r.swift = r.sections.some((s) => s.name.startsWith('__swift5'));
  if (opts.objc !== false) guard('Objective-C', () => parseObjc(b, r, ptrAt, bindAt), undefined);
  return r;
}

function parseObjc(b: Bin, r: MachO, ptrAt: (va: number) => number, bindAt: Map<number, string>) {
  const P = r.is64 ? 8 : 4;
  const off = r.vaToOff;
  const str = (va: number) => { const o = off(va); return o < 0 ? '' : b.cstr(o, 4096, 'utf8'); };
  const sec = (n: string) => r.sections.filter((s) => s.name === n);
  const u32 = (va: number) => { const o = off(va); return o >= 0 && b.has(o, 4) ? b.u32(o) : 0; };
  const i32 = (va: number) => { const o = off(va); return o >= 0 && b.has(o, 4) ? b.i32(o) : 0; };
  const mlist = (va: number, cls: boolean): ObjcMethod[] => {
    if (!va) return [];
    const ent = u32(va), n = Math.min(u32(va + 4), 20000), out: ObjcMethod[] = [];
    if (ent & 0x80000000) { // listes relatives
      for (let i = 0; i < n; i++) {
        const e = va + 8 + i * 12, nref = e + i32(e);
        const name = ent & 0x40000000 ? str(nref) : str(ptrAt(nref)) || str(nref);
        out.push({ name, types: str(e + 4 + i32(e + 4)), imp: i32(e + 8) ? e + 8 + i32(e + 8) : 0, cls });
      }
    } else for (let i = 0; i < n; i++) { const e = va + 8 + i * 3 * P; out.push({ name: str(ptrAt(e)), types: str(ptrAt(e + P)), imp: ptrAt(e + 2 * P), cls }); }
    return out;
  };
  const plist = (va: number): string[] => { if (!va) return []; const n = Math.min(ptrAt(va), 4096), out: string[] = []; for (let i = 0; i < n; i++) { const pr = ptrAt(va + P + i * P); out.push(str(ptrAt(pr + P))); } return out; };
  const props = (va: number) => { if (!va) return []; const n = Math.min(u32(va + 4), 4096), out = []; for (let i = 0; i < n; i++) { const e = va + 8 + i * 2 * P; out.push({ name: str(ptrAt(e)), attrs: str(ptrAt(e + P)) }); } return out; };
  const roOf = (cls: number) => { const d = ptrAt(cls + 4 * P); return r.is64 ? d - (d % 8) : d - (d % 4); };
  const className = (cls: number) => (cls ? str(ptrAt(roOf(cls) + (r.is64 ? 24 : 16))) : '');
  for (const s of sec('__objc_classlist')) {
    for (let i = 0; i < s.size / P && i < 100000; i++) {
      const c = ptrAt(s.addr + i * P);
      if (!c) continue;
      const roa = roOf(c), N = r.is64 ? 24 : 16;
      const meta = ptrAt(c), mro = meta ? roOf(meta) : 0;
      const ivars: ObjcClass['ivars'] = [], iv = ptrAt(roa + N + 3 * P);
      if (iv) { const n = Math.min(u32(iv + 4), 4096); for (let k = 0; k < n; k++) { const e = iv + 8 + k * (3 * P + 8); ivars.push({ off: u32(ptrAt(e)), name: str(ptrAt(e + P)), type: str(ptrAt(e + 2 * P)) }); } }
      const sup = ptrAt(c + P);
      r.objc.classes.push({
        name: str(ptrAt(roa + N)), addr: c, super: className(sup) || (bindAt.get(c + P) ?? '').replace(/^_OBJC_CLASS_\$_/, ''), methods: [...mlist(ptrAt(roa + N + P), false), ...(mro ? mlist(ptrAt(mro + N + P), true) : [])],
        protocols: plist(ptrAt(roa + N + 2 * P)), ivars, props: props(ptrAt(roa + N + 5 * P)), swift: (ptrAt(c + 4 * P) & 3) !== 0,
      });
    }
  }
  for (const s of sec('__objc_catlist')) {
    for (let i = 0; i < s.size / P && i < 100000; i++) {
      const c = ptrAt(s.addr + i * P);
      if (!c) continue;
      const name = className(ptrAt(c + P)) || (bindAt.get(c + P) ?? '').replace(/^_OBJC_CLASS_\$_/, '');
      r.objc.classes.push({ name, addr: c, super: '', category: str(ptrAt(c)), methods: [...mlist(ptrAt(c + 2 * P), false), ...mlist(ptrAt(c + 3 * P), true)], protocols: plist(ptrAt(c + 4 * P)), ivars: [], props: props(ptrAt(c + 5 * P)), swift: false });
    }
  }
  for (const s of sec('__objc_protolist')) for (let i = 0; i < s.size / P && i < 100000; i++) { const q = ptrAt(s.addr + i * P); if (q) r.objc.protocols.push({ name: str(ptrAt(q + P)), methods: [3, 4, 5, 6].flatMap((k) => mlist(ptrAt(q + k * P), k === 4 || k === 6).map((m) => m.name)) }); }
  for (const s of sec('__objc_selrefs')) for (let i = 0; i < s.size / P && i < 500000; i++) { const n = str(ptrAt(s.addr + i * P)); if (n) r.objc.selrefs.push({ addr: s.addr + i * P, name: n }); }
  for (const s of sec('__objc_classrefs')) for (let i = 0; i < s.size / P && i < 500000; i++) { const a = s.addr + i * P, n = bindAt.get(a)?.replace(/^_OBJC_CLASS_\$_/, '') || className(ptrAt(a)); if (n) r.objc.classrefs.push({ addr: a, name: n }); }
}

/** SuperBlob de signature Apple : CodeDirectory, droits (entitlements), CMS. */
export function parseCodeSign(blob: Uint8Array): any {
  const b = new Bin(blob, false);
  if (b.u32(0) !== 0xfade0cc0) return { error: 'SuperBlob absent' };
  const out: any = { blobs: [], directories: [] };
  for (let i = 0; i < Math.min(b.u32(8), 64); i++) {
    const type = b.u32(12 + i * 8), o = b.u32(16 + i * 8), magic = b.u32(o), len = b.u32(o + 4);
    out.blobs.push({ slot: type, magic: hex(magic), length: len });
    if (magic === 0xfade0c02) {
      const fl = b.u32(o + 12), hs = b.u8(o + 36), ht = b.u8(o + 37), v = b.u32(o + 8);
      out.directories.push({
        version: hex(v), identifier: b.cstr(o + b.u32(o + 20), 512), hashType: ['?', 'SHA-1', 'SHA-256', 'SHA-256 tronqué', 'SHA-384', 'SHA-512'][ht], hashSize: hs, codeSlots: b.u32(o + 28), specialSlots: b.u32(o + 24), codeLimit: b.u32(o + 32), pageSize: 1 << b.u8(o + 39),
        team: v >= 0x20200 && b.u32(o + 48) ? b.cstr(o + b.u32(o + 48), 64) : undefined,
        flags: [[1, 'HOST'], [2, 'ADHOC'], [0x100, 'HARD'], [0x200, 'KILL'], [0x400, 'EXPIRES'], [0x800, 'RESTRICT'], [0x1000, 'ENFORCEMENT'], [0x2000, 'LIBRARY_VALIDATION'], [0x10000, 'RUNTIME (hardened)'], [0x20000, 'LINKER_SIGNED']].filter(([m]) => fl & (m as number)).map((x) => x[1]), cdhash: sha256(b.slice(o, len)).slice(0, 40),
      });
    } else if (magic === 0xfade7171) out.entitlements = b.slice(o + 8, len - 8).toString('utf8');
    else if (magic === 0xfade7172) out.entitlementsDer = len - 8;
    else if (magic === 0xfade0b01 && len > 8) out.cms = pkcs7Summary(b.slice(o + 8, len - 8));
    else if (magic === 0xfade0c01) out.requirements = len;
  }
  return out;
}
