// Complete analysis of the PE/COFF format (Windows executables, EFI, drivers), without dependencies.
import { Bin, md5, sha256, entropy, hex } from '../util/bin.ts';
import { pkcs7Summary } from './asn1.ts';
import { plural } from '../util/cut.ts';

export interface PeSection { name: string; va: number; vsize: number; raw: number; rsize: number; chars: number; entropy: number; r: boolean; w: boolean; x: boolean }
export interface PeImport { dll: string; name: string; ordinal?: number; hint?: number; iat: number; delay: boolean }
export interface PeExport { name: string; ordinal: number; rva: number; forward?: string }
export interface PeResource { type: string; name: string; lang: number; rva: number; size: number; off: number }
/** .pdata entry; parent: start of the entry to which a chained fragment (UNW_FLAG_CHAININFO) is attached */
export interface RuntimeFunction { start: number; end: number; unwind: number; chained: boolean; handler?: number; parent?: number }
export interface Pe {
  is64: boolean; machine: number; machineName: string; timestamp: number; chars: string[]; subsystem: string; dllChars: string[]; rawDllChars: number;
  entry: number; base: bigint; imageSize: number; headerSize: number; fileAlign: number; sectAlign: number; checksum: number; linker: string; osVersion: string;
  isDll: boolean; isDriver: boolean; isEfi: boolean; isNet: boolean;
  sections: PeSection[]; imports: PeImport[]; exports: PeExport[]; exportName: string; resources: PeResource[];
  dirs: { rva: number; size: number }[]; tls: number[]; /** Thread-local data: the initial content (relative addresses), the zeros after it, the word that takes the number of the module. */ tlsBlock?: { start: number; end: number; zero: number; index: number; align: number }; runtime: RuntimeFunction[]; debug: any[]; pdb?: { path: string; guid: string; age: number };
  rich: { product: number; build: number; count: number; desc: string }[]; imphash: string; overlay: { off: number; size: number; entropy: number } | null;
  loadConfig: Record<string, any> | null; relocs: { rva: number; type: number }[]; guardFunctions: number[];
  warnings: string[];
  rvaToOff(rva: number): number; offToRva(off: number): number;
}

const MACHINES: Record<number, string> = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0xa641: 'ARM64EC', 0xa64e: 'ARM64X', 0x1c0: 'ARM', 0x1c4: 'ARM Thumb-2', 0x1c2: 'Thumb', 0x200: 'IA-64', 0x166: 'MIPS R4000', 0x1f0: 'PowerPC', 0x1f2: 'PowerPC BE (Xbox 360)', 0x184: 'Alpha', 0x1a6: 'SH4', 0xebc: 'EFI bytecode', 0x5032: 'RISC-V 32', 0x5064: 'RISC-V 64', 0x6232: 'LoongArch 32', 0x6264: 'LoongArch 64', 0x268: 'M68k' };
const SUBSYS: Record<number, string> = { 0: 'unknown', 1: 'native (driver)', 2: 'Windows GUI', 3: 'Windows console', 5: 'OS/2', 7: 'POSIX', 9: 'Windows CE', 10: 'EFI application', 11: 'EFI boot service driver', 12: 'EFI runtime driver', 13: 'EFI ROM', 14: 'Xbox', 16: 'Windows boot application' };
const DLLCH: [number, string][] = [[0x20, 'HIGH_ENTROPY_VA'], [0x40, 'DYNAMIC_BASE'], [0x80, 'FORCE_INTEGRITY'], [0x100, 'NX_COMPAT'], [0x200, 'NO_ISOLATION'], [0x400, 'NO_SEH'], [0x800, 'NO_BIND'], [0x1000, 'APPCONTAINER'], [0x2000, 'WDM_DRIVER'], [0x4000, 'GUARD_CF'], [0x8000, 'TERMINAL_SERVER_AWARE']];
const FCH: [number, string][] = [[1, 'RELOCS_STRIPPED'], [2, 'EXECUTABLE'], [0x20, 'LARGE_ADDRESS_AWARE'], [0x100, '32BIT'], [0x200, 'DEBUG_STRIPPED'], [0x1000, 'SYSTEM'], [0x2000, 'DLL']];
const RT: Record<number, string> = { 1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 7: 'FONTDIR', 8: 'FONT', 9: 'ACCELERATOR', 10: 'RCDATA', 11: 'MESSAGETABLE', 12: 'GROUP_CURSOR', 14: 'GROUP_ICON', 16: 'VERSION', 17: 'DLGINCLUDE', 19: 'PLUGPLAY', 20: 'VXD', 21: 'ANICURSOR', 22: 'ANIICON', 23: 'HTML', 24: 'MANIFEST' };
const RICH: Record<number, string> = { 0x0000: 'unknown', 0x0001: 'import (ordinal)', 0x0002: 'linker510', 0x0004: 'linker600', 0x0006: 'cvtres500', 0x000a: 'c++ 12.00 (VC6)', 0x000b: 'c 12.00 (VC6)', 0x000e: 'masm 6.13', 0x0015: 'c 12.00 sp', 0x0016: 'c++ 12.00 sp', 0x005d: 'import (VS2003)', 0x005f: 'c (VS2003)', 0x0060: 'c++ (VS2003)', 0x006d: 'c (VS2005)', 0x006e: 'c++ (VS2005)', 0x007b: 'import (VS2008)', 0x0083: 'c (VS2008)', 0x0084: 'c++ (VS2008)', 0x0091: 'link (VS2008)', 0x0093: 'import (VS2008)', 0x009d: 'link (VS2010)', 0x00aa: 'c (VS2010)', 0x00ab: 'c++ (VS2010)', 0x00cc: 'link (VS2012)', 0x00ce: 'c (VS2012)', 0x00cf: 'c++ (VS2012)', 0x00de: 'link (VS2013)', 0x00e0: 'c (VS2013)', 0x00e1: 'c++ (VS2013)', 0x00ff: 'cvtres (VS2015+)', 0x0100: 'export (VS2015+)', 0x0101: 'import (VS2015+)', 0x0102: 'link (VS2015+)', 0x0103: 'masm (VS2015+)', 0x0104: 'c (VS2015+)', 0x0105: 'c++ (VS2015+)', 0x0106: 'cil c (VS2015+)', 0x0107: 'cil c++ (VS2015+)', 0x0108: 'c LTCG (VS2015+)', 0x0109: 'c++ LTCG (VS2015+)', 0x010a: 'c LTCG/PGO (VS2015+)', 0x010b: 'c++ LTCG/PGO (VS2015+)', 0x010c: 'profiled' };
/** Ordinal→name table used by imphash for ws2_32/oleaut32 (common subset). */
const WS2: Record<number, string> = { 1: 'accept', 2: 'bind', 3: 'closesocket', 4: 'connect', 5: 'getpeername', 6: 'getsockname', 7: 'getsockopt', 8: 'htonl', 9: 'htons', 10: 'ioctlsocket', 11: 'inet_addr', 12: 'inet_ntoa', 13: 'listen', 14: 'ntohl', 15: 'ntohs', 16: 'recv', 17: 'recvfrom', 18: 'select', 19: 'send', 20: 'sendto', 21: 'setsockopt', 22: 'shutdown', 23: 'socket', 51: 'gethostbyaddr', 52: 'gethostbyname', 53: 'getprotobyname', 55: 'getservbyname', 57: 'gethostname', 101: 'wsaasyncselect', 111: 'wsagetlasterror', 112: 'wsasetlasterror', 115: 'wsastartup', 116: 'wsacleanup', 151: '__wsafdisset' };
const OLEAUT: Record<number, string> = { 2: 'sysallocstring', 3: 'sysreallocstring', 4: 'sysallocstringlen', 6: 'sysfreestring', 7: 'sysstringlen', 8: 'variantinit', 9: 'variantclear', 10: 'variantcopy', 12: 'variantchangetype', 15: 'safearraycreate', 16: 'safearraydestroy', 23: 'safearrayaccessdata', 24: 'safearrayunaccessdata', 25: 'safearraygetelement', 26: 'safearrayputelement', 77: 'safearrayptrofindex', 147: 'variantchangetypeex', 150: 'sysstringbytelen', 161: 'loadtypelib', 162: 'loadregtypelib', 183: 'loadtypelibex', 200: 'geterrorinfo', 201: 'seterrorinfo', 411: 'safearraycreatevector', 420: 'oleloadpictureex' };

export function isPe(b: Uint8Array): boolean {
  if (b.length < 0x40 || b[0] !== 0x4d || b[1] !== 0x5a) return false;
  const o = new DataView(b.buffer, b.byteOffset).getUint32(0x3c, true);
  return o + 24 <= b.length && b[o] === 0x50 && b[o + 1] === 0x45 && b[o + 2] === 0 && b[o + 3] === 0;
}

export function parsePe(data: Uint8Array, opts: { runtime?: boolean; resources?: boolean; entropies?: boolean; relocs?: boolean } = {}): Pe {
  const b = new Bin(data), warnings: string[] = [];
  const guard = <T>(what: string, f: () => T, d: T): T => { try { return f(); } catch (e: any) { warnings.push(`${what}: ${e.message}`); return d; } };
  const pe = b.u32(0x3c);
  if (b.u32(pe) !== 0x4550) throw new Error('PE signature missing');
  const machine = b.u16(pe + 4), nsec = b.u16(pe + 6), optSize = b.u16(pe + 20), fch = b.u16(pe + 22), opt = pe + 24;
  const magic = b.u16(opt), is64 = magic === 0x20b;
  if (magic !== 0x10b && magic !== 0x20b) warnings.push(`Unusual optional header (${hex(magic)})`);
  const base = is64 ? b.u64(opt + 24) : BigInt(b.u32(opt + 28));
  const ndir = Math.min(16, b.u32(opt + (is64 ? 108 : 92))), dirOff = opt + (is64 ? 112 : 96);
  const dirs: { rva: number; size: number }[] = [];
  for (let i = 0; i < 16; i++) dirs.push(i < ndir && b.has(dirOff + i * 8, 8) ? { rva: b.u32(dirOff + i * 8), size: b.u32(dirOff + i * 8 + 4) } : { rva: 0, size: 0 });
  const sections: PeSection[] = [];
  for (let i = 0; i < Math.min(nsec, 512); i++) {
    const s = opt + optSize + i * 40;
    if (!b.has(s, 40)) { warnings.push('Truncated section table'); break; }
    const chars = b.u32(s + 36), raw = b.u32(s + 20), rsize = b.u32(s + 16);
    sections.push({ name: b.fixstr(s, 8), vsize: b.u32(s + 8), va: b.u32(s + 12), rsize, raw, chars, entropy: opts.entropies === false ? 0 : entropy(b.slice(raw, rsize)), r: !!(chars & 0x40000000), w: !!(chars & 0x80000000), x: !!(chars & 0x20000000) || !!(chars & 0x20) });
  }
  // COFF long names (“/123”)
  const symtab = b.u32(pe + 12), nsyms = b.u32(pe + 16);
  if (symtab && nsyms) for (const s of sections) { const m = s.name.match(/^\/(\d+)$/); if (m) s.name = b.cstr(symtab + nsyms * 18 + Number(m[1]), 64) || s.name; }
  const fileAlign = b.u32(opt + 36) || 512;
  const rvaToOff = (rva: number): number => {
    for (const s of sections) if (rva >= s.va && rva < s.va + Math.max(s.vsize, s.rsize)) { const d = rva - s.va; return d < s.rsize ? s.raw - (s.raw % Math.min(512, fileAlign)) + d : -1; }
    return rva < b.u32(opt + 60) && rva < b.length ? rva : -1;
  };
  const offToRva = (off: number): number => { for (const s of sections) if (off >= s.raw && off < s.raw + s.rsize) return s.va + off - s.raw; return off < b.u32(opt + 60) ? off : -1; };
  const str = (rva: number, max = 1024) => { const o = rvaToOff(rva); return o < 0 ? '' : b.cstr(o, max); };
  const psz = is64 ? 8 : 4;

  // Imports
  const imports: PeImport[] = [];
  const thunks = (dll: string, lookup: number, iat: number, delay: boolean) => {
    for (let i = 0; i < 20000; i++) {
      const o = rvaToOff(lookup + i * psz);
      if (o < 0 || !b.has(o, psz)) break;
      const v = is64 ? b.u64(o) : BigInt(b.u32(o));
      if (!v) break;
      if (v >> BigInt(psz * 8 - 1)) { const ord = Number(v & 0xffffn); imports.push({ dll, name: `#${ord}`, ordinal: ord, iat: iat + i * psz, delay }); }
      else { const ho = rvaToOff(Number(v & 0x7fffffffn)); imports.push({ dll, name: ho < 0 ? '?' : b.cstr(ho + 2, 1024), hint: ho < 0 ? undefined : b.u16(ho), iat: iat + i * psz, delay }); }
    }
  };
  guard('imports', () => {
    for (let i = 0; dirs[1].rva && i < 2048; i++) {
      const o = rvaToOff(dirs[1].rva + i * 20);
      if (o < 0 || !b.has(o, 20)) break;
      const oft = b.u32(o), nm = b.u32(o + 12), ft = b.u32(o + 16);
      if (!nm && !ft) break;
      thunks(str(nm, 256), oft && rvaToOff(oft) >= 0 ? oft : ft, ft, false);
    }
  }, undefined);
  guard('delay imports', () => {
    for (let i = 0; dirs[13].rva && i < 1024; i++) {
      const o = rvaToOff(dirs[13].rva + i * 32);
      if (o < 0 || !b.has(o, 32)) break;
      const nm = b.u32(o + 4);
      if (!nm) break;
      const fix = b.u32(o) & 1 ? (x: number) => x : (x: number) => x - Number(base);
      thunks(str(fix(nm), 256), fix(b.u32(o + 16)), fix(b.u32(o + 12)), true);
    }
  }, undefined);
  // Imphash (pefile method)
  const imphash = imports.length ? md5(imports.filter((i) => !i.delay).map((i) => {
    const d = i.dll.toLowerCase().replace(/\.(ocx|sys|dll)$/, '');
    const n = i.ordinal !== undefined ? (d === 'ws2_32' || d === 'wsock32' ? WS2[i.ordinal] : d === 'oleaut32' ? OLEAUT[i.ordinal] : undefined) ?? `ord${i.ordinal}` : i.name.toLowerCase();
    return `${d}.${n}`;
  }).join(',')) : '';

  // Exports
  let exportName = '';
  const exports = guard('exports', () => {
    const out: PeExport[] = [];
    if (!dirs[0].rva) return out;
    const o = rvaToOff(dirs[0].rva);
    if (o < 0) return out;
    exportName = str(b.u32(o + 12), 256);
    const ordBase = b.u32(o + 16), nf = Math.min(b.u32(o + 20), 200000), nn = Math.min(b.u32(o + 24), 200000), af = rvaToOff(b.u32(o + 28)), an = rvaToOff(b.u32(o + 32)), ao = rvaToOff(b.u32(o + 36));
    const names = new Map<number, string[]>();
    for (let i = 0; i < nn && an >= 0 && ao >= 0; i++) { const idx = b.u16(ao + i * 2), n = str(b.u32(an + i * 4)); names.set(idx, [...(names.get(idx) ?? []), n]); }
    for (let i = 0; i < nf && af >= 0; i++) {
      const rva = b.u32(af + i * 4);
      if (!rva) continue;
      const fwd = rva >= dirs[0].rva && rva < dirs[0].rva + dirs[0].size ? str(rva, 512) : undefined;
      for (const name of names.get(i) ?? ['']) out.push({ name, ordinal: ordBase + i, rva, forward: fwd });
    }
    return out;
  }, [] as PeExport[]);

  // Resources
  const resources = opts.resources === false ? [] : guard('resources', () => {
    const out: PeResource[] = [];
    const root = dirs[2].rva ? rvaToOff(dirs[2].rva) : -1;
    if (root < 0) return out;
    const walk = (off: number, depth: number, path: string[], seen: Set<number>) => {
      if (depth > 3 || seen.has(off) || !b.has(off, 16) || out.length > 20000) return;
      seen.add(off);
      const n = b.u16(off + 12) + b.u16(off + 14);
      for (let i = 0; i < Math.min(n, 4096); i++) {
        const e = off + 16 + i * 8;
        if (!b.has(e, 8)) return;
        const id = b.u32(e), d = b.u32(e + 4);
        const name = id & 0x80000000 ? b.utf16(root + (id & 0x7fffffff) + 2, b.u16(root + (id & 0x7fffffff))) : depth === 0 ? RT[id] ?? `#${id}` : `#${id}`;
        if (d & 0x80000000) walk(root + (d & 0x7fffffff), depth + 1, [...path, name], seen);
        else { const q = root + d; if (b.has(q, 16)) out.push({ type: path[0] ?? name, name: path[1] ?? name, lang: depth >= 2 ? id & 0xffff : 0, rva: b.u32(q), size: b.u32(q + 4), off: rvaToOff(b.u32(q)) }); }
      }
    };
    walk(root, 0, [], new Set());
    return out;
  }, [] as PeResource[]);

  // TLS
  const tls = guard('TLS', () => {
    const out: number[] = [];
    const o = dirs[9].rva ? rvaToOff(dirs[9].rva) : -1;
    if (o < 0) return out;
    const cb = is64 ? Number(b.u64(o + 24) - base) : b.u32(o + 12) - Number(base);
    for (let i = 0; i < 64; i++) { const q = rvaToOff(cb + i * psz); if (q < 0 || !b.has(q, psz)) break; const v = is64 ? b.u64(q) : BigInt(b.u32(q)); if (!v) break; out.push(Number(v - base)); }
    return out;
  }, [] as number[]);
  const tlsBlock = guard('TLS', () => { const o = dirs[9].rva ? rvaToOff(dirs[9].rva) : -1; if (o < 0 || !b.has(o, 4 * psz + 8)) return undefined; const at = (i: number) => Number((is64 ? b.u64(o + 8 * i) : BigInt(b.u32(o + 4 * i))) - base), al = b.u32(o + 4 * psz + 4) >>> 20 & 15; return { start: at(0), end: at(1), index: at(2), zero: b.u32(o + 4 * psz), align: al ? 1 << al - 1 : 16 }; }, undefined);

  // .pdata (x64 / ARM64 / ARM)
  const runtime = opts.runtime === false ? [] : guard('exception table', () => {
    const out: RuntimeFunction[] = [];
    const o = dirs[3].rva ? rvaToOff(dirs[3].rva) : -1;
    if (o < 0) return out;
    if (machine === 0x8664) {
      for (let p = o; p + 12 <= o + dirs[3].size && b.has(p, 12); p += 12) {
        const start = b.u32(p), end = b.u32(p + 4), unwind = b.u32(p + 8);
        if (!start) continue;
        const u = rvaToOff(unwind & ~1);
        let chained = false, handler: number | undefined, parent: number | undefined;
        if (u >= 0 && b.has(u, 4)) {
          const fl = b.u8(u) >> 3, cnt = b.u8(u + 2), tail = u + 4 + ((cnt + 1) & ~1) * 2;
          chained = !!(fl & 4);
          if (fl & 3 && b.has(tail, 4)) handler = b.u32(tail);
          // Chained fragment: the parent entry's RUNTIME_FUNCTION follows the unwind codes
          if (chained && b.has(tail, 12)) parent = b.u32(tail);
        }
        out.push({ start, end, unwind, chained, handler, ...(parent !== undefined ? { parent } : {}) });
      }
    } else if (machine === 0xaa64 || machine === 0xa641 || machine === 0x1c4) {
      for (let p = o; p + 8 <= o + dirs[3].size && b.has(p, 8); p += 8) {
        const start = b.u32(p), d = b.u32(p + 4), flag = d & 3;
        if (!start) continue;
        let len = 0;
        const scale = machine === 0x1c4 ? 2 : 4;
        if (flag) len = ((d >>> 2) & 0x7ff) * scale;
        else { const u = rvaToOff(d); if (u >= 0 && b.has(u, 4)) len = (b.u32(u) & 0x3ffff) * scale; }
        out.push({ start: start & ~1, end: (start & ~1) + len, unwind: flag ? 0 : d, chained: false });
      }
    }
    return out;
  }, [] as RuntimeFunction[]);

  // Debug / PDB
  let pdb: Pe['pdb'];
  const DBG: Record<number, string> = { 1: 'COFF', 2: 'CODEVIEW', 3: 'FPO', 4: 'MISC', 9: 'BORLAND', 12: 'VC_FEATURE', 13: 'POGO', 14: 'ILTCG', 16: 'REPRO', 17: 'portable PDB', 19: 'PDBCHECKSUM', 20: 'EX_DLLCHARACTERISTICS' };
  const debug = guard('debug', () => {
    const out: any[] = [];
    const o = dirs[6].rva ? rvaToOff(dirs[6].rva) : -1;
    if (o < 0) return out;
    for (let i = 0; i < Math.min(32, dirs[6].size / 28); i++) {
      const p = o + i * 28;
      if (!b.has(p, 28)) break;
      const type = b.u32(p + 12), size = b.u32(p + 16), ptr = b.u32(p + 24);
      const e: any = { type: DBG[type] ?? `#${type}`, timestamp: b.u32(p + 4), size, kind: type, off: ptr };
      if (type === 2 && b.has(ptr, 24)) {
        if (b.u32(ptr) === 0x53445352) { pdb = { guid: b.guid(ptr + 4), age: b.u32(ptr + 20), path: b.cstr(ptr + 24, 520, 'utf8') }; e.pdb = pdb; }
        else if (b.u32(ptr) === 0x3031424e) { pdb = { guid: b.u32(ptr + 8).toString(16), age: b.u32(ptr + 12), path: b.cstr(ptr + 16, 520) }; e.pdb = pdb; }
      }
      if (type === 20 && b.has(ptr, 4)) { const f = b.u32(ptr); e.flags = [[1, 'CET_COMPAT'], [2, 'CET_COMPAT_STRICT'], [4, 'CET_SET_CONTEXT_IP_VALIDATION_RELAXED'], [8, 'CET_DYNAMIC_APIS_ALLOW_IN_PROC'], [0x40, 'FORWARD_CFI_COMPAT'], [0x80, 'HOTPATCH_COMPATIBLE']].filter(([m]) => f & (m as number)).map((x) => x[1]); }
      out.push(e);
    }
    return out;
  }, [] as any[]);

  // Rich header
  const rich = guard('Rich header', () => {
    const area = b.slice(0x40, pe - 0x40), at = area.indexOf('Rich');
    if (at < 0) return [];
    const key = area.readUInt32LE(at + 4);
    const out: Pe['rich'] = [];
    for (let p = at - 8; p >= 0; p -= 8) {
      const a = (area.readUInt32LE(p) ^ key) >>> 0, c = (area.readUInt32LE(p + 4) ^ key) >>> 0;
      if (a === 0x536e6144) break;
      if (a === 0 && c === 0) continue;
      out.unshift({ product: a >>> 16, build: a & 0xffff, count: c, desc: RICH[a >>> 16] ?? `tool 0x${(a >>> 16).toString(16)}` });
    }
    return out;
  }, []);

  // Relocations
  const relocs = opts.relocs === false ? [] : guard('relocations', () => {
    const out: { rva: number; type: number }[] = [];
    const o = dirs[5].rva ? rvaToOff(dirs[5].rva) : -1;
    if (o < 0) return out;
    // An aberrant directory size (damaged file) must not produce millions of entries: stated cap
    if (dirs[5].size > b.length) warnings.push(`relocation directory of ${plural(dirs[5].size, 'byte')}, larger than the file: bounded to the file`);
    for (let p = o; p + 8 <= o + dirs[5].size && b.has(p, 8);) {
      const page = b.u32(p), size = b.u32(p + 4);
      if (size < 8) break;
      for (let q = p + 8; q + 2 <= p + size && b.has(q, 2) && out.length < 4_000_000; q += 2) { const e = b.u16(q); if (e >> 12) out.push({ rva: page + (e & 0xfff), type: e >> 12 }); }
      if (out.length >= 4_000_000) { warnings.push('4,000,000 relocations read: reading stopped there (damaged directory?)'); break; }
      p += size;
    }
    return out;
  }, [] as { rva: number; type: number }[]);

  // Load config
  const guardFunctions: number[] = [];
  const loadConfig = guard('load config', () => {
    const o = dirs[10].rva ? rvaToOff(dirs[10].rva) : -1;
    if (o < 0) return null;
    const size = Math.min(b.u32(o), 0x180), P = (off32: number, off64: number): bigint | undefined => { const q = is64 ? off64 : off32; return q && q + psz <= size && b.has(o + q, psz) ? (is64 ? b.u64(o + q) : BigInt(b.u32(o + q))) : undefined; };
    const lc: Record<string, any> = { size, timestamp: b.u32(o + 4), securityCookie: P(60, 88), seHandlerTable: P(64, 96), seHandlerCount: P(68, 104), guardCFCheck: P(72, 112), guardCFDispatch: P(76, 120), guardCFTable: P(80, 128), guardCFCount: P(84, 136) };
    const gf = is64 ? 144 : 88;
    if (gf + 4 <= size) {
      const f = b.u32(o + gf);
      lc.guardFlags = hex(f);
      lc.guard = [[0x100, 'CF_INSTRUMENTED'], [0x200, 'CFW_INSTRUMENTED'], [0x400, 'CF_FUNCTION_TABLE_PRESENT'], [0x800, 'SECURITY_COOKIE_UNUSED'], [0x1000, 'PROTECT_DELAYLOAD_IAT'], [0x10000, 'CF_LONGJUMP_TABLE_PRESENT'], [0x20000, 'RF_INSTRUMENTED'], [0x100000, 'RF_STRICT'], [0x400000, 'EH_CONTINUATION_TABLE_PRESENT'], [0x800000, 'XFG_ENABLED'], [0x1000000, 'CASTGUARD_PRESENT'], [0x2000000, 'MEMCPY_PRESENT']].filter(([m]) => f & (m as number)).map((x) => x[1]);
      const stride = 4 + (f >>> 28), tab = lc.guardCFTable as bigint | undefined, cnt = Math.min(Number(lc.guardCFCount ?? 0n), 500000);
      if (tab && tab > base) { const t = rvaToOff(Number(tab - base)); if (t >= 0) for (let i = 0; i < cnt && b.has(t + i * stride, 4); i++) guardFunctions.push(b.u32(t + i * stride)); }
    }
    Object.assign(lc, { volatileMetadata: P(160, 256), guardEHContTable: P(164, 264), guardEHContCount: P(168, 272), guardXFGCheck: P(172, 280), guardXFGDispatch: P(176, 288), guardXFGTableDispatch: P(180, 296), castGuard: P(184, 304), guardMemcpy: P(188, 312) });
    for (const k of Object.keys(lc)) if (lc[k] === undefined) delete lc[k];
    for (const k of Object.keys(lc)) if (typeof lc[k] === 'bigint') lc[k] = hex(lc[k]);
    return lc;
  }, null);

  // Overlay
  let end = 0;
  for (const s of sections) end = Math.max(end, s.raw + s.rsize);
  const certOff = dirs[4].rva;
  let overlay: Pe['overlay'] = null;
  if (end && end < b.length) { const stop = certOff >= end && certOff + dirs[4].size >= b.length ? certOff : b.length; if (stop > end) overlay = { off: end, size: stop - end, entropy: entropy(b.slice(end, Math.min(stop - end, 4 << 20))) }; }
  const subsystem = b.u16(opt + 68), dc = b.u16(opt + 70);
  return {
    is64, machine, machineName: MACHINES[machine] ?? hex(machine), timestamp: b.u32(pe + 8), chars: FCH.filter(([m]) => fch & m).map((x) => x[1]), subsystem: SUBSYS[subsystem] ?? `#${subsystem}`,
    dllChars: DLLCH.filter(([m]) => dc & m).map((x) => x[1]), rawDllChars: dc, entry: b.u32(opt + 16), base, imageSize: b.u32(opt + 56), headerSize: b.u32(opt + 60), fileAlign, sectAlign: b.u32(opt + 32),
    checksum: b.u32(opt + 64), linker: `${b.u8(opt + 2)}.${b.u8(opt + 3)}`, osVersion: `${b.u16(opt + 40)}.${b.u16(opt + 42)}`, isDll: !!(fch & 0x2000), isDriver: subsystem === 1, isEfi: subsystem >= 10 && subsystem <= 13, isNet: !!dirs[14].rva,
    sections, imports, exports, exportName, resources, dirs, tls, tlsBlock, runtime, debug, pdb, rich, imphash, overlay, loadConfig, relocs, guardFunctions, warnings, rvaToOff, offToRva,
  };
}

/** Recomputed PE checksum. */
export function peChecksum(data: Uint8Array): number {
  const b = new Bin(data), off = b.u32(0x3c) + 24 + 64;
  let sum = 0;
  for (let i = 0; i < data.length; i += 2) {
    if (i === off || i === off + 2) continue;
    sum += i + 1 < data.length ? b.u16(i) : data[i];
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return (sum & 0xffff) + (sum >>> 16) + data.length;
}

/** Authenticode certificates. */
export function peCertificates(data: Uint8Array, pe: Pe): any[] {
  const out: any[] = [], b = new Bin(data), d = pe.dirs[4];
  for (let p = d.rva; d.rva && p + 8 < d.rva + d.size && b.has(p, 8);) {
    const len = b.u32(p), rev = b.u16(p + 4), type = b.u16(p + 6);
    if (len < 8) break;
    const body = b.slice(p + 8, len - 8);
    out.push({ offset: p, length: len, revision: hex(rev), type: type === 2 ? 'PKCS#7 SignedData' : hex(type), ...(type === 2 ? pkcs7Summary(body) : {}) });
    p += Math.ceil(len / 8) * 8;
  }
  return out;
}

/** Authenticode hash (SHA-256 without checksum or signature). */
export function authentihash(data: Uint8Array, pe: Pe): string {
  const b = new Bin(data), opt = b.u32(0x3c) + 24, ck = opt + 64, sec = opt + (pe.is64 ? 112 : 96) + 32;
  const end = pe.dirs[4].rva ? Math.min(pe.dirs[4].rva, data.length) : data.length;
  return sha256(Buffer.concat([b.slice(0, ck), b.slice(ck + 4, sec - ck - 4), b.slice(sec + 8, end - sec - 8)]));
}

/** Version information (VS_VERSION_INFO). */
export function peVersion(data: Uint8Array, pe: Pe): Record<string, string> {
  const r = pe.resources.find((x) => x.type === 'VERSION');
  if (!r || r.off < 0) return {};
  const b = new Bin(data).sub(r.off, r.size), out: Record<string, string> = {};
  const al = (x: number) => (x + 3) & ~3;
  const walk = (p: number, end: number, depth: number) => {
    while (p + 6 < end && b.has(p, 6)) {
      const len = b.u16(p), vlen = b.u16(p + 2), type = b.u16(p + 4);
      if (!len) return;
      const key = b.utf16z(p + 6, 256), vs = al(p + 6 + key.length * 2 + 2);
      if (depth === 0 && key === 'VS_VERSION_INFO' && vlen >= 52 && b.has(vs, 52)) {
        const v = (o: number) => `${b.u16(vs + o + 2)}.${b.u16(vs + o)}.${b.u16(vs + o + 6)}.${b.u16(vs + o + 4)}`;
        out['#FileVersion'] = v(8); out['#ProductVersion'] = v(16);
      } else if (type === 1 && vlen && depth >= 3) out[key] = b.utf16(vs, vlen).replace(/(?<!\0)\0+$/, '');
      const kids = depth === 0 ? al(vs + vlen) : vs + (type === 1 ? (depth >= 3 ? vlen * 2 : 0) : vlen);
      if (depth < 4 && kids < p + len) walk(al(kids), p + len, depth + 1);
      p = al(p + len);
    }
  };
  try { walk(0, b.length, 0); } catch { /* damaged resource */ }
  return out;
}
export function peManifest(data: Uint8Array, pe: Pe): string | null {
  const r = pe.resources.find((x) => x.type === 'MANIFEST');
  return r && r.off >= 0 ? Buffer.from(data.subarray(r.off, r.off + r.size)).toString('utf8').replace(/^\ufeff/, '') : null;
}

/** Flat memory image (without relocation). */
export function peImage(data: Uint8Array, pe: Pe): Buffer {
  const img = Buffer.alloc(Math.min(pe.imageSize, 1 << 30));
  Buffer.from(data.buffer, data.byteOffset, Math.min(pe.headerSize, data.length)).copy(img, 0);
  for (const s of pe.sections) Buffer.from(data.buffer, data.byteOffset + s.raw, Math.max(0, Math.min(s.rsize, data.length - s.raw))).copy(img, s.va);
  return img;
}

/** COFF object (.obj): header, sections, symbols. */
export function parseCoff(data: Uint8Array) {
  const b = new Bin(data);
  const machine = b.u16(0), ns = b.u16(2), sp = b.u32(8), nsym = b.u32(12), so = 20 + b.u16(16);
  const strt = sp + nsym * 18;
  const name = (o: number) => (b.u32(o) ? b.fixstr(o, 8) : b.cstr(strt + b.u32(o + 4), 1024));
  const sections = Array.from({ length: ns }, (_, i) => { const s = so + i * 40; let n = b.fixstr(s, 8); const m = n.match(/^\/(\d+)$/); if (m) n = b.cstr(strt + Number(m[1])); return { name: n, va: b.u32(s + 12), vsize: b.u32(s + 8), raw: b.u32(s + 20), rsize: b.u32(s + 16), relptr: b.u32(s + 24), nrel: b.u16(s + 32), chars: b.u32(s + 36) }; });
  const symbols: { name: string; value: number; section: number; type: number; cls: number; index: number }[] = [];
  for (let i = 0; i < nsym; i++) { const p = sp + i * 18; if (!b.has(p, 18)) break; symbols.push({ name: name(p), value: b.u32(p + 8), section: b.i16(p + 12), type: b.u16(p + 14), cls: b.u8(p + 16), index: i }); i += b.u8(p + 17); }
  return { machine, machineName: MACHINES[machine] ?? hex(machine), sections, symbols };
}
export const isCoff = (b: Uint8Array) => b.length > 20 && (b[0] | (b[1] << 8)) in MACHINES && (b[2] | (b[3] << 8)) > 0 && (b[2] | (b[3] << 8)) < 200 && (b[16] | (b[17] << 8)) === 0;
