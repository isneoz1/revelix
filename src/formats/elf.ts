// Complete analysis of the ELF format (Linux, Android, BSD, consoles, firmware, kernel modules, cores).
import { Bin, hex, entropy } from '../util/bin.ts';

export interface ElfSection { index: number; name: string; type: number; typeName: string; flags: number; addr: number; off: number; size: number; link: number; info: number; align: number; entsize: number; entropy: number }
export interface ElfSegment { type: number; typeName: string; flags: number; off: number; vaddr: number; paddr: number; filesz: number; memsz: number; align: number }
/** Symbol; other: the whole st_other byte (vis is its visibility; on 64-bit PowerPC its bits 5 to 7 give the local entry point). */
export interface ElfSymbol { name: string; value: number; size: number; type: number; bind: number; vis: number; other: number; shndx: number; version?: string; dynamic: boolean }
export interface ElfReloc { off: number; type: number; sym: number; symName: string; addend: number; typeName?: string; plt: boolean }
export interface FdeRange { start: number; end: number; lsda?: number; /** Comes from .ARM.exidx: only the start is known. */ exidx?: boolean }
export interface Elf {
  is64: boolean; le: boolean; machine: number; machineName: string; type: number; typeName: string; osabi: string; flags: number; entry: number; interp: string;
  sections: ElfSection[]; segments: ElfSegment[]; symbols: ElfSymbol[]; dynsyms: ElfSymbol[]; relocs: ElfReloc[]; dynamic: { tag: number; name: string; value: number; str?: string }[];
  needed: string[]; soname: string; rpath: string[]; runpath: string[]; buildId: string; notes: any[]; fdes: FdeRange[]; initArray: number[]; finiArray: number[]; init?: number; fini?: number;
  versions: { needs: Record<string, string[]>; defs: string[] }; debuglink?: { file: string; crc: number }; isStatic: boolean; stripped: boolean; comment: string[]; warnings: string[];
  base: bigint; vaToOff(va: number): number;
}

const EM: Record<number, string> = { 2: 'SPARC', 3: 'x86', 4: 'm68k', 7: 'i860', 8: 'MIPS', 15: 'PA-RISC', 18: 'SPARC32+', 20: 'PowerPC', 21: 'PowerPC64', 22: 's390', 23: 'SPU', 36: 'V800', 40: 'ARM', 42: 'SuperH', 43: 'SPARC V9', 44: 'TriCore', 50: 'IA-64', 62: 'x86-64', 75: 'VAX', 76: 'CRIS', 83: 'AVR', 87: 'V850', 88: 'M32R', 92: 'OpenRISC', 93: 'ARC', 94: 'Xtensa', 105: 'MSP430', 106: 'Blackfin', 113: 'Nios II', 140: 'TI C6000', 164: 'Hexagon', 167: 'NDS32', 173: 'RX', 179: '8051', 183: 'AArch64', 185: 'AVR32', 189: 'MicroBlaze', 190: 'CUDA', 195: 'ARCv2', 224: 'AMD GPU', 243: 'RISC-V', 247: 'BPF', 251: 'NEC VE', 252: 'C-SKY', 258: 'LoongArch', 0x9026: 'Alpha', 0xabc7: 'Xtensa (old)' };
const ET = ['NONE', 'REL', 'EXEC', 'DYN', 'CORE'];
const SHT: Record<number, string> = { 0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA', 5: 'HASH', 6: 'DYNAMIC', 7: 'NOTE', 8: 'NOBITS', 9: 'REL', 11: 'DYNSYM', 14: 'INIT_ARRAY', 15: 'FINI_ARRAY', 16: 'PREINIT_ARRAY', 17: 'GROUP', 18: 'SYMTAB_SHNDX', 19: 'RELR', 0x60000001: 'ANDROID_REL', 0x60000002: 'ANDROID_RELA', 0x6fffff00: 'ANDROID_RELR', 0x6ffffff5: 'GNU_ATTRIBUTES', 0x6ffffff6: 'GNU_HASH', 0x6ffffffd: 'VERDEF', 0x6ffffffe: 'VERNEED', 0x6fffffff: 'VERSYM', 0x70000001: 'ARM_EXIDX', 0x70000003: 'ARM_ATTRIBUTES' };
const PT: Record<number, string> = { 0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE', 5: 'SHLIB', 6: 'PHDR', 7: 'TLS', 0x6474e550: 'GNU_EH_FRAME', 0x6474e551: 'GNU_STACK', 0x6474e552: 'GNU_RELRO', 0x6474e553: 'GNU_PROPERTY', 0x65a3dbe6: 'OPENBSD_RANDOMIZE', 0x70000000: 'ARCH0', 0x70000001: 'ARM_EXIDX' };
const DT: Record<number, string> = { 1: 'NEEDED', 2: 'PLTRELSZ', 3: 'PLTGOT', 4: 'HASH', 5: 'STRTAB', 6: 'SYMTAB', 7: 'RELA', 8: 'RELASZ', 9: 'RELAENT', 10: 'STRSZ', 11: 'SYMENT', 12: 'INIT', 13: 'FINI', 14: 'SONAME', 15: 'RPATH', 16: 'SYMBOLIC', 17: 'REL', 18: 'RELSZ', 19: 'RELENT', 20: 'PLTREL', 21: 'DEBUG', 22: 'TEXTREL', 23: 'JMPREL', 24: 'BIND_NOW', 25: 'INIT_ARRAY', 26: 'FINI_ARRAY', 27: 'INIT_ARRAYSZ', 28: 'FINI_ARRAYSZ', 29: 'RUNPATH', 30: 'FLAGS', 32: 'PREINIT_ARRAY', 33: 'PREINIT_ARRAYSZ', 35: 'RELRSZ', 36: 'RELR', 37: 'RELRENT', 0x6000000f: 'ANDROID_REL', 0x60000011: 'ANDROID_RELA', 0x6ffffef5: 'GNU_HASH', 0x6ffffff0: 'VERSYM', 0x6ffffff9: 'RELACOUNT', 0x6ffffffb: 'FLAGS_1', 0x6ffffffc: 'VERDEF', 0x6ffffffd: 'VERDEFNUM', 0x6ffffffe: 'VERNEED', 0x6fffffff: 'VERNEEDNUM' };
const OSABI: Record<number, string> = { 0: 'System V', 1: 'HP-UX', 2: 'NetBSD', 3: 'Linux', 6: 'Solaris', 8: 'IRIX', 9: 'FreeBSD', 12: 'OpenBSD', 64: 'ARM EABI', 97: 'ARM', 255: 'standalone' };

export const isElf = (b: Uint8Array) => b.length > 52 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46;

export function parseElf(data: Uint8Array, opts: { entropies?: boolean } = {}): Elf {
  const is64 = data[4] === 2, le = data[5] !== 2, b = new Bin(data, le), warnings: string[] = [];
  const guard = <T>(what: string, f: () => T, d: T): T => { try { return f(); } catch (e: any) { warnings.push(`${what}: ${e.message}`); return d; } };
  const P = is64 ? 8 : 4, ptr = (o: number) => (is64 ? b.n64(o) : b.u32(o));
  const type = b.u16(16), machine = b.u16(18), entry = ptr(24), phoff = ptr(24 + P), shoff = ptr(24 + 2 * P), flags = b.u32(24 + 3 * P), h = 28 + 3 * P;
  const phentsize = b.u16(h + 2), phnum = b.u16(h + 4), shentsize = b.u16(h + 6);
  let shnum = b.u16(h + 8), shstrndx = b.u16(h + 10);
  if (shoff && b.has(shoff, shentsize) && shentsize >= 40) {
    if (!shnum) shnum = is64 ? b.n64(shoff + 32) : b.u32(shoff + 20);
    if (shstrndx === 0xffff) shstrndx = b.u32(shoff + (is64 ? 40 : 24));
  }
  const segments: ElfSegment[] = guard('segments', () => {
    const out: ElfSegment[] = [];
    for (let i = 0; i < Math.min(phnum, 4096); i++) {
      const o = phoff + i * phentsize;
      if (!b.has(o, phentsize)) break;
      const t = b.u32(o);
      out.push(is64
        ? { type: t, typeName: PT[t] ?? hex(t), flags: b.u32(o + 4), off: b.n64(o + 8), vaddr: b.n64(o + 16), paddr: b.n64(o + 24), filesz: b.n64(o + 32), memsz: b.n64(o + 40), align: b.n64(o + 48) }
        : { type: t, typeName: PT[t] ?? hex(t), off: b.u32(o + 4), vaddr: b.u32(o + 8), paddr: b.u32(o + 12), filesz: b.u32(o + 16), memsz: b.u32(o + 20), flags: b.u32(o + 24), align: b.u32(o + 28) });
    }
    return out;
  }, []);
  const sections: ElfSection[] = guard('sections', () => {
    const out: ElfSection[] = [];
    for (let i = 0; i < Math.min(shnum, 65536); i++) {
      const o = shoff + i * shentsize;
      if (!shoff || !b.has(o, shentsize)) break;
      const t = b.u32(o + 4);
      const s = is64
        ? { index: i, nameOff: b.u32(o), type: t, flags: b.n64(o + 8), addr: b.n64(o + 16), off: b.n64(o + 24), size: b.n64(o + 32), link: b.u32(o + 40), info: b.u32(o + 44), align: b.n64(o + 48), entsize: b.n64(o + 56) }
        : { index: i, nameOff: b.u32(o), type: t, flags: b.u32(o + 8), addr: b.u32(o + 12), off: b.u32(o + 16), size: b.u32(o + 20), link: b.u32(o + 24), info: b.u32(o + 28), align: b.u32(o + 32), entsize: b.u32(o + 36) };
      out.push({ ...s, name: '', typeName: SHT[t] ?? hex(t), entropy: opts.entropies === false || t === 8 ? 0 : entropy(b.slice(s.off, Math.min(s.size, 8 << 20))) });
    }
    const st = out[shstrndx];
    if (st) for (const s of out) s.name = b.cstr(st.off + (s as any).nameOff, 256);
    return out;
  }, []);
  // High address (kernel): non-zero base to stay within 53 bits.
  let base = 0n;
  if (is64) {
    const hi = segments.filter((s) => s.type === 1 && s.vaddr > Number.MAX_SAFE_INTEGER);
    if (hi.length) {
      // The 4 GB that hold the lowest high address: x86-64 0xffffffff…, ARM64 0xffff8000…, PowerPC 0xc000…, LoongArch 0x9000…
      base = segments.reduce((m, s, i) => { const v = s.type === 1 && s.vaddr > Number.MAX_SAFE_INTEGER ? b.u64(phoff + i * phentsize + 16) : m; return v < m ? v : m; }, (1n << 64n) - 1n) & ~0xffffffffn;
      const raw = (o: number) => Number(BigInt.asIntN(64, b.u64(o)) - BigInt.asIntN(64, base));
      // Loaded at a low address all the same (per-CPU data of a kernel, at 0): same arithmetic, the address wraps at 2^64
      segments.forEach((s, i) => { const o = phoff + i * phentsize; if (s.vaddr > Number.MAX_SAFE_INTEGER || s.type === 1) s.vaddr = raw(o + 16); });
      sections.forEach((s, i) => { const o = shoff + i * shentsize; if (s.addr > Number.MAX_SAFE_INTEGER || (s.flags & 2 && s.addr < 2 ** 32)) s.addr = raw(o + 16); });
    }
  }
  const norm = (o: number) => { if (!is64) return b.u32(o); const v = b.u64(o); return base && v >= base ? Number(BigInt.asIntN(64, v) - BigInt.asIntN(64, base)) : Number(v); };
  const loads = segments.filter((s) => s.type === 1);
  /** Entry point: a kernel gives the physical address, translated through the segment that holds it. */
  const entryVa = (): number => {
    if (!base) { const g = loads.some((s) => entry >= s.vaddr && entry < s.vaddr + s.memsz) ? undefined : loads.find((s) => s.flags & 1 && s.paddr !== s.vaddr && entry >= s.paddr && entry < s.paddr + s.memsz); return g ? g.vaddr + entry - g.paddr : entry; }
    const v = b.u64(24), a = Number(BigInt.asIntN(64, v) - BigInt.asIntN(64, base));
    if (loads.some((s) => a >= s.vaddr && a < s.vaddr + s.memsz)) return a;
    const g = loads.find((s) => Number(v) >= s.paddr && Number(v) < s.paddr + s.memsz && s.flags & 1) ?? loads.find((s) => Number(v) >= s.paddr && Number(v) < s.paddr + s.memsz);
    return g ? g.vaddr + Number(v) - g.paddr : a;
  };
  const vaToOff = (va: number): number => {
    for (const s of loads) if (va >= s.vaddr && va < s.vaddr + s.filesz) return s.off + va - s.vaddr;
    if (!loads.length) for (const s of sections) if (s.type !== 8 && s.addr && va >= s.addr && va < s.addr + s.size) return s.off + va - s.addr;
    return -1;
  };

  // Dynamic section
  const dynamic: Elf['dynamic'] = [];
  const dt = (n: number) => dynamic.find((d) => d.tag === n)?.value;
  guard('dynamic', () => {
    const seg = segments.find((s) => s.type === 2), sec = sections.find((s) => s.type === 6);
    const off = seg ? seg.off : sec ? sec.off : -1, size = seg ? seg.filesz : sec ? sec.size : 0;
    for (let o = off; off >= 0 && o + 2 * P <= off + size && b.has(o, 2 * P); o += 2 * P) {
      const tag = is64 ? b.n64(o) : b.u32(o);
      if (!tag) break;
      dynamic.push({ tag, name: DT[tag] ?? hex(tag), value: norm(o + P) });
    }
  }, undefined);
  const strtabVa = dt(5), strOff = strtabVa !== undefined ? vaToOff(strtabVa) : -1;
  const dstr = (o: number) => (strOff >= 0 ? b.cstr(strOff + o, 2048, 'utf8') : '');
  for (const d of dynamic) if ([1, 14, 15, 29].includes(d.tag)) d.str = dstr(d.value);

  // GNU versions
  const versions: Elf['versions'] = { needs: {}, defs: [] };
  const verIdx = new Map<number, string>();
  guard('versions', () => {
    const vn = dt(0x6ffffffe), vnum = dt(0x6fffffff) ?? 0;
    let o = vn !== undefined ? vaToOff(vn) : -1;
    for (let i = 0; o >= 0 && i < Math.min(vnum, 256); i++) {
      const cnt = b.u16(o + 2), file = dstr(b.u32(o + 4));
      let a = o + b.u32(o + 8);
      for (let k = 0; k < cnt; k++) { const nm = dstr(b.u32(a + 8)); verIdx.set(b.u16(a + 6) & 0x7fff, nm); (versions.needs[file] ??= []).push(nm); const nx = b.u32(a + 12); if (!nx) break; a += nx; }
      const nx = b.u32(o + 12);
      if (!nx) break;
      o += nx;
    }
    const vd = dt(0x6ffffffc), vdn = dt(0x6ffffffd) ?? 0;
    o = vd !== undefined ? vaToOff(vd) : -1;
    for (let i = 0; o >= 0 && i < Math.min(vdn, 256); i++) {
      const a = o + b.u32(o + 12), nm = dstr(b.u32(a));
      verIdx.set(b.u16(o + 4) & 0x7fff, nm);
      versions.defs.push(nm);
      const nx = b.u32(o + 16);
      if (!nx) break;
      o += nx;
    }
  }, undefined);

  // Symbols
  const readSyms = (off: number, count: number, strBase: number, dyn: boolean, versym = -1): ElfSymbol[] => {
    const out: ElfSymbol[] = [], ent = is64 ? 24 : 16;
    for (let i = 0; i < Math.min(count, 4_000_000); i++) {
      const o = off + i * ent;
      if (!b.has(o, ent)) break;
      const info = b.u8(o + (is64 ? 4 : 12));
      const v = versym >= 0 && b.has(versym + i * 2, 2) ? verIdx.get(b.u16(versym + i * 2) & 0x7fff) : undefined;
      out.push({ name: b.cstr(strBase + b.u32(o), 8192, 'utf8'), value: norm(o + (is64 ? 8 : 4)), size: is64 ? b.n64(o + 16) : b.u32(o + 8), type: info & 0xf, bind: info >> 4, vis: b.u8(o + (is64 ? 5 : 13)) & 3, other: b.u8(o + (is64 ? 5 : 13)), shndx: b.u16(o + (is64 ? 6 : 14)), dynamic: dyn, version: v });
    }
    return out;
  };
  let symbols: ElfSymbol[] = [], dynsyms: ElfSymbol[] = [];
  guard('symbols', () => {
    const st = sections.find((s) => s.type === 2);
    if (st && sections[st.link]) symbols = readSyms(st.off, Math.floor(st.size / (is64 ? 24 : 16)), sections[st.link].off, false);
    const vs = dt(0x6ffffff0), vsOff = vs !== undefined ? vaToOff(vs) : -1;
    const ds = sections.find((s) => s.type === 11);
    if (ds && sections[ds.link]) dynsyms = readSyms(ds.off, Math.floor(ds.size / (is64 ? 24 : 16)), sections[ds.link].off, true, vsOff);
    else if (dt(6) !== undefined && strOff >= 0) {
      // Without a section table: count via DT_HASH or DT_GNU_HASH.
      const so = vaToOff(dt(6)!);
      let n = 0;
      const hv = dt(4), gh = dt(0x6ffffef5);
      if (hv !== undefined) n = b.u32(vaToOff(hv) + 4);
      else if (gh !== undefined) {
        const g = vaToOff(gh), nb = b.u32(g), symoff = b.u32(g + 4), bloom = b.u32(g + 8), bk = g + 16 + bloom * P, ch = bk + nb * 4;
        let max = 0;
        for (let i = 0; i < nb; i++) max = Math.max(max, b.u32(bk + i * 4));
        if (max >= symoff) { while (!(b.u32(ch + (max - symoff) * 4) & 1)) max++; n = max + 1; } else n = symoff;
      }
      dynsyms = readSyms(so, n, strOff, true, vsOff);
    }
  }, undefined);

  // Relocations
  const relocs: ElfReloc[] = [];
  const addRel = (off: number, size: number, rela: boolean, syms: ElfSymbol[], plt: boolean, secBase = 0) => {
    const ent = rela ? 3 * P : 2 * P;
    for (let o = off; o + ent <= off + size && b.has(o, ent) && relocs.length < 4_000_000; o += ent) {
      const info = is64 ? b.u64(o + 8) : BigInt(b.u32(o + 4));
      let sym = is64 ? Number(info >> 32n) : Number(info >> 8n), ty = is64 ? Number(info & 0xffffffffn) : Number(info & 0xffn);
      if (is64 && machine === 8 && le) { sym = b.u32(o + 8); ty = b.u8(o + 15); }
      relocs.push({ off: norm(o) + secBase, type: ty, sym, symName: syms[sym]?.name ?? '', addend: rela ? (is64 ? Number(b.i64(o + 2 * P)) : b.i32(o + 2 * P)) : 0, plt });
    }
  };
  guard('relocations', () => {
    if (type === 1) {
      for (const s of sections) if (s.type === 4 || s.type === 9) addRel(s.off, s.size, s.type === 4, sections[s.link]?.type === 2 ? symbols : dynsyms, false, sections[s.info]?.addr ?? 0);
    } else {
      const rela = dt(7), rel = dt(17), jmp = dt(23);
      if (rela !== undefined) addRel(vaToOff(rela), dt(8) ?? 0, true, dynsyms, false);
      if (rel !== undefined) addRel(vaToOff(rel), dt(18) ?? 0, false, dynsyms, false);
      if (jmp !== undefined) addRel(vaToOff(jmp), dt(2) ?? 0, dt(20) === 7, dynsyms, true);
      const relr = dt(36);
      if (relr !== undefined) {
        const o = vaToOff(relr), n = (dt(35) ?? 0) / P;
        let where = 0;
        const REL: Record<number, number> = { 62: 8, 183: 1027, 40: 23, 3: 8, 243: 3 };
        for (let i = 0; i < n; i++) {
          const v = is64 ? b.u64(o + i * 8) : BigInt(b.u32(o + i * 4));
          if (!(v & 1n)) { where = Number(v); relocs.push({ off: where, type: REL[machine] ?? -1, sym: 0, symName: '', addend: 0, plt: false }); where += P; }
          else { for (let k = 1; k < P * 8; k++) if ((v >> BigInt(k)) & 1n) relocs.push({ off: where + (k - 1) * P, type: REL[machine] ?? -1, sym: 0, symName: '', addend: 0, plt: false }); where += (P * 8 - 1) * P; }
        }
      }
      const aps = dt(0x60000011) ?? dt(0x6000000f);
      if (aps !== undefined) readAps2(vaToOff(aps), dt(0x60000011) !== undefined);
    }
  }, undefined);
  /** Packed Android relocations (APS2). */
  function readAps2(o: number, rela: boolean) {
    if (o < 0 || b.slice(o, 4).toString('latin1') !== 'APS2') return;
    let p = o + 4;
    const s = () => { const [v, q] = b.sleb(p); p = q; return v; };
    let left = s(), off = s(), addend = 0;
    while (left > 0) {
      const n = s(), fl = s();
      let info = 0, dOff = 0;
      const gInfo = !!(fl & 1), gOff = !!(fl & 2), gAdd = !!(fl & 4), hasAdd = !!(fl & 8);
      if (gOff) dOff = s();
      if (gInfo) info = s();
      if (hasAdd && gAdd) addend += s(); else if (!hasAdd) addend = 0;
      for (let i = 0; i < n && left > 0; i++, left--) {
        off += gOff ? dOff : s();
        if (!gInfo) info = s();
        if (hasAdd && !gAdd) addend += s();
        const sym = is64 ? Math.floor(info / 4294967296) : info >>> 8;
        relocs.push({ off, type: is64 ? info % 4294967296 : info & 0xff, sym, symName: dynsyms[sym]?.name ?? '', addend: rela ? addend : 0, plt: false });
      }
      if (!n) break;
    }
  }

  // Notes
  const notes: any[] = [];
  let buildId = '';
  const noteArea = (off: number, size: number, where: string) => {
    for (let p = off; p + 12 <= off + size && b.has(p, 12);) {
      const ns = b.u32(p), ds = b.u32(p + 4), ty = b.u32(p + 8);
      if (ns > 256 || ds > 1 << 24) break;
      const name = b.fixstr(p + 12, ns), d = p + 12 + ((ns + 3) & ~3), desc = b.slice(d, ds);
      const n: any = { owner: name, type: ty, size: ds, where };
      if (name === 'GNU' && ty === 3) { n.kind = 'BUILD_ID'; n.value = desc.toString('hex'); buildId ||= n.value; }
      else if (name === 'GNU' && ty === 1 && ds >= 16) { n.kind = 'ABI_TAG'; n.value = `${['Linux', 'Hurd', 'Solaris', 'FreeBSD'][b.u32(d)] ?? '?'} ${b.u32(d + 4)}.${b.u32(d + 8)}.${b.u32(d + 12)}`; }
      else if (name === 'GNU' && ty === 5) {
        n.kind = 'PROPERTY'; n.value = [];
        for (let q = d; q + 8 <= d + ds;) {
          const pt = b.u32(q), pl = b.u32(q + 4), v = pl >= 4 && b.has(q + 8, 4) ? b.u32(q + 8) : 0;
          if (pt === 0xc0000002) n.value.push(...[[1, 'IBT'], [2, 'SHSTK']].filter(([m]) => v & (m as number)).map((x) => x[1]));
          if (pt === 0xc0000000) n.value.push(...[[1, 'BTI'], [2, 'PAC'], [4, 'GCS']].filter(([m]) => v & (m as number)).map((x) => x[1]));
          q += 8 + Math.ceil(pl / P) * P;
        }
      } else if (name === 'Android' && ty === 1 && ds >= 4) { n.kind = 'ANDROID_API'; n.value = { api: b.u32(d), ndk: ds > 4 ? b.fixstr(d + 4, 64) : undefined }; }
      else if (name === 'Go' && ty === 4) { n.kind = 'GO_BUILD_ID'; n.value = desc.toString('latin1'); }
      else if (name === 'stapsdt') { n.kind = 'SDT'; const s = desc.subarray(3 * P).toString('latin1').split('\0'); n.value = `${s[0]}:${s[1]} ${s[2] ?? ''}`; }
      else if (name === 'FDO') { n.kind = ty === 0xcafe1a7e ? 'PACKAGE' : 'DLOPEN'; n.value = desc.toString('utf8').replace(/(?<!\0)\0+$/, ''); }
      else if (name === 'Xen') n.kind = 'XEN';
      notes.push(n);
      p = d + ((ds + 3) & ~3);
    }
  };
  guard('notes', () => {
    const segs = segments.filter((s) => s.type === 4);
    for (const s of segs) noteArea(s.off, s.filesz, 'PT_NOTE');
    for (const s of sections) if (s.type === 7 && !segs.some((g) => s.off >= g.off && s.off < g.off + g.filesz)) noteArea(s.off, s.size, s.name);
  }, undefined);

  // .eh_frame → function bounds
  const fdes = guard('eh_frame', () => {
    const sec = sections.find((s) => s.name === '.eh_frame');
    let off = sec?.off ?? -1, size = sec?.size ?? 0, va = sec?.addr ?? 0;
    if (off < 0) {
      const hd = segments.find((s) => s.type === 0x6474e550);
      if (!hd) return [];
      const enc = b.u8(hd.off + 1);
      if ((enc & 0x0f) !== 0x0b || (enc & 0x70) !== 0x10) return [];
      va = hd.vaddr + 4 + b.i32(hd.off + 4);
      off = vaToOff(va);
      const seg = loads.find((s) => off >= s.off && off < s.off + s.filesz);
      size = seg ? seg.off + seg.filesz - off : 0;
    }
    return off < 0 ? [] : parseEhFrame(b, off, size, va, is64);
  }, [] as FdeRange[]);
  // .ARM.exidx → function starts (ARM and Thumb)
  if (machine === 40) guard('ARM.exidx', () => {
    const sec = sections.find((s) => s.type === 0x70000001), seg = segments.find((s) => s.type === 0x70000001), off = sec?.off ?? seg?.off ?? -1, size = sec?.size ?? seg?.filesz ?? 0, va = sec?.addr ?? seg?.vaddr ?? 0;
    if (off < 0 || type === 1) return;
    for (let i = 0; i + 8 <= size && b.has(off + i, 8); i += 8) { const w = b.u32(off + i), d = (w << 1) >> 1; if (w & 0x80000000) continue; const start = (va + i + d) >>> 0; if (start && b.u32(off + i + 4) !== 0) fdes.push({ start, end: 0, exidx: true }); }
  }, undefined);

  const arr = (tag: number, szTag: number, secName: string): number[] => {
    let off = -1, size = 0;
    const v = dt(tag);
    if (v !== undefined) { off = vaToOff(v); size = dt(szTag) ?? 0; } else { const s = sections.find((x) => x.name === secName); if (s) { off = s.off; size = s.size; } }
    const out: number[] = [];
    for (let i = 0; off >= 0 && i * P < size && b.has(off + i * P, P) && i < 4096; i++) {
      let a = norm(off + i * P);
      if (v !== undefined) { const r = relocs.find((x) => x.off === v + i * P); if (r) a = r.symName ? dynsyms[r.sym]?.value ?? a : r.addend || a; }
      if (a > 0 && a < Number.MAX_SAFE_INTEGER && a !== 0xffffffff) out.push(a);
    }
    return out;
  };
  const comment = guard('comment', () => { const s = sections.find((x) => x.name === '.comment'); return s ? [...new Set(b.slice(s.off, s.size).toString('latin1').split('\0').filter(Boolean))] : []; }, [] as string[]);
  const dl = sections.find((s) => s.name === '.gnu_debuglink');
  const interpSeg = segments.find((s) => s.type === 3);
  return {
    is64, le, machine, machineName: EM[machine] ?? `EM_${machine}`, type, typeName: ET[type] ?? hex(type), osabi: OSABI[data[7]] ?? `#${data[7]}`, flags, entry: entryVa(), interp: interpSeg ? b.cstr(interpSeg.off, 256) : '',
    sections, segments, symbols, dynsyms, relocs, dynamic, needed: dynamic.filter((d) => d.tag === 1).map((d) => d.str!), soname: dynamic.find((d) => d.tag === 14)?.str ?? '',
    rpath: dynamic.filter((d) => d.tag === 15).flatMap((d) => d.str!.split(':')), runpath: dynamic.filter((d) => d.tag === 29).flatMap((d) => d.str!.split(':')), buildId, notes, fdes,
    initArray: guard('init_array', () => arr(25, 27, '.init_array'), []), finiArray: guard('fini_array', () => arr(26, 28, '.fini_array'), []), init: dt(12), fini: dt(13), versions,
    debuglink: dl ? { file: b.cstr(dl.off, 256), crc: b.u32(dl.off + dl.size - 4) } : undefined, isStatic: !interpSeg && !dynamic.length && type !== 1, stripped: !symbols.length, comment, warnings, base, vaToOff,
  };
}

/** Decodes the FDEs of an .eh_frame (also used for Mach-O). */
export function parseEhFrame(b: Bin, off: number, size: number, va: number, is64: boolean): FdeRange[] {
  const out: FdeRange[] = [];
  const cies = new Map<number, { enc: number; lsda: number; aug: boolean }>();
  const readEnc = (p: number, enc: number, pc: number): [number, number] => {
    let v: number, q: number;
    switch (enc & 0x0f) {
      case 0: v = is64 ? Number(b.i64(p)) : b.u32(p); q = p + (is64 ? 8 : 4); break;
      case 1: [v, q] = b.uleb(p); break;
      case 2: v = b.u16(p); q = p + 2; break;
      case 3: v = b.u32(p); q = p + 4; break;
      case 4: v = Number(b.u64(p)); q = p + 8; break;
      case 9: [v, q] = b.sleb(p); break;
      case 10: v = b.i16(p); q = p + 2; break;
      case 11: v = b.i32(p); q = p + 4; break;
      case 12: v = Number(b.i64(p)); q = p + 8; break;
      default: throw new Error('encoding');
    }
    if ((enc & 0x70) === 0x10) v += pc;
    return [v, q];
  };
  const end = Math.min(off + size, b.length);
  for (let p = off; p + 4 <= end;) {
    let len = b.u32(p), h = 4;
    if (len === 0xffffffff) { len = b.n64(p + 4); h = 12; }
    if (!len) { p += 4; continue; }
    const body = p + h, next = body + len;
    if (next > end) break;
    try {
      const id = b.u32(body);
      if (id === 0) {
        let q = body + 4;
        const ver = b.u8(q++), aug = b.cstr(q, 16);
        q += aug.length + 1;
        if (aug.includes('eh')) q += is64 ? 8 : 4;
        [, q] = b.uleb(q); [, q] = b.sleb(q);
        if (ver === 1) q++; else [, q] = b.uleb(q);
        let enc = 0, lsda = 0xff;
        if (aug[0] === 'z') {
          [, q] = b.uleb(q);
          for (const c of aug.slice(1)) { if (c === 'R') enc = b.u8(q++); else if (c === 'L') lsda = b.u8(q++); else if (c === 'P') { const e = b.u8(q++); [, q] = readEnc(q, e & 0x7f, 0); } }
        }
        cies.set(p, { enc, lsda, aug: aug[0] === 'z' });
      } else {
        const cie = cies.get(body - id);
        if (cie) {
          const pc = va + (body + 4 - off);
          const [start, q] = readEnc(body + 4, cie.enc, pc);
          const [n, q2] = readEnc(q, cie.enc & 0x0f, 0);
          let l: number | undefined;
          if (cie.aug && cie.lsda !== 0xff) { const [al, q3] = b.uleb(q2); if (al) { const [v] = readEnc(q3, cie.lsda & 0x7f, va + (q3 - off)); if (v) l = v; } }
          if (n > 0 && start > 0) out.push({ start, end: start + n, lsda: l });
        }
      }
    } catch { /* entry skipped */ }
    p = next;
  }
  return out;
}
