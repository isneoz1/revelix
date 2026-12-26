// What the decompiler engine must never take for local variables. The specifications only declare the main memory:
// what a program writes to I/O ports, to the control registers of the processor or to memory beyond the declared range
// would pass for an unused result, and vanish from the pseudo-C.
import { language } from '../sleigh/languages.ts';
import { Sleigh } from '../sleigh/sleigh.ts';

export interface Places {
  /** Elements added to the global memory, and spaces whose own ranges they replace. */
  global: string; replace: string[];
  /** Spaces global as a whole when the specification says nothing about them. */
  spaces: string[];
  /** Elements that can change by themselves, or act when written. */
  changing: string;
  /** Control registers by name, with their size. */
  registers: Map<string, number>;
}

/** Registers of the processor that live in the data memory: the only part of it that is not global. */
const CORE: [RegExp, string, [number, number][]][] = [
  [/^avr8:LE:16:/, 'mem', [[0, 0x1f]]],
  [/^PIC-1[267].*(C5x|C5xx)$/, 'DATA', [[0, 0], [2, 4]]],
  [/^PIC-16:/, 'DATA', [[0, 0], [2, 4], [0xa, 0xa]]],
  [/^PIC-17:/, 'DATA', [[0, 4], [8, 0xa], [0xd, 0xf], [0x18, 0x19]]],
  [/^PIC-18:/, 'DATA', [[0xfd8, 0xfef], [0xff3, 0xfff]]],
  [/^HCS-12:/, 'RAM', [[0x30, 0x30]]],
  [/^HCS-12X/, 'RAM', [[0x10, 0x10], [0x16, 0x17], [0x30, 0x30]]],
];
/** Hardware stacks and tables of virtual machines: what is written there is already told by the code. */
const INNER = /^(HWSTACK|constantPool|localVariableArray|parameterSpace|ExecTable|register)$/;
/** Spaces made of ports and control registers only. */
export const PORTS = /^(io|csreg|sysreg|iocsr|E?SFR|PORT)$/;
/** Control registers that carry a value, then those that only the program changes; the flags packed with the condition codes are told otherwise (see “effects” in hwview.ts). */
const CONTROL: [RegExp, RegExp, RegExp?][] = [
  [/^PowerPC/, /^(MSR|C?SRR[01]|sr\d+|spr(?!100$)[0-9a-f]{3}|dcr[0-9a-f]{3}|TB[LU][rw])$/],
  [/^SuperH/, /^(SSR|SPC|VBR|SGR|DBR)$/],
  [/^(68000|Coldfire)/, /^(VBR|CACR|CAAR|[SD]FC|USP|MSP|ISP|TC|[ID]?TT[01]|MMUSR|URP|SRP|CRP|PCR|BUSCR|MBB|RAMBAR[01]|AC[01]|ACUSR|CAC)$/],
  [/^sparc/i, /^(S?TICK|SOFTINT|PCR|PIC|asr(1[6-9]|2\d|3[01]))$/, /^(PSTATE|PIL|TBA|TL|GL|WSTATE|CLEANWIN|OTHERWIN|VER|GSR|HPSTATE\d|HTSTATE\d|HINTP\d|HTBA\d|HVER\d)$/],
  [/^z(80|180|182|84)/i, /^(I|R|rCBAR|rCBR|rBBR)$/],
  [/^tricore/, /^(SYSCON|COMPAT|SMACON|ICR|BIV|BTV|ISP|[PD]STR|DATR|DEADD|[PD]IE[TA]R|PMA\d|[PD]CON\d|DBGSR|(EX|CR|SW)EVT|DMS|DCX|DBGTCR|TR\w+(EVT|ADR|DR)|CCTRL|CCNT|ICNT|M\dCNT)$/],
  [/^avr32/, /^(EVBA|ACBA|CPUCR|ECR|JECR|JOSP|JAVA_LV\d|JTBA|JBCR|COUNT|COMPARE|TLB\w+|PTBR|MMUCR|PCC(NT|R)|PCNT\d|BEAR|MPU\w+|SS_\w+|RSR_\w+|RAR_\w+)$/],
  [/^CR16/, /^(ISP|USP|INTBASE|CFG|DBS|DSR|DCR|CAR[01])$/],
  [/^M16C/, /^(INTB|ISP)$/],
  [/^ARM/, /^([cs]psr|fpexc|fpinst2?)$/],
];
/** Control registers the specifications already declare: only their names are needed. */
const KNOWN: [RegExp, RegExp][] = [
  [/^MIPS/, /^(Index|Random|EntryLo[01]|Context|PageMask|PageGrain|Wired|HWREna|BadVAddr|Count|EntryHi|Compare|Status|IntCtl|SRSCtl|SRSMap|Cause|EPC|PRId|EBase|Config\d?|LLAddr|WatchLo\d?|WatchHi\d?|XContext|Debug|DEPC|PerfCnt\w*|ErrCtl|CacheErr\w*|(Tag|Data)(Lo|Hi)\w*|ErrorEPC|DESAVE|KScratch\d|UserLocal|SegCtl\d|MVP\w+|VPE\w+|TC\w+)$/],
  [/^pa-risc/i, /^cr\d+$/],
  [/^AARCH64/, /_el(?:[0-3]|12)$|^(daif|spsel|currentel|uao|pan|tco|allint)$/],
];

const cache = new Map<string, Places>();
export function places(lang: string): Places {
  let out = cache.get(lang); if (out) return out;
  out = { global: '', replace: [], spaces: [], changing: '', registers: new Map() }; cache.set(lang, out);
  /** Registers of a space declared whole: named, but not declared again. */
  const inside: [string, number][] = [];
  // x86: the grammar is heavy and nothing else needs it here
  if (/^x86/.test(lang)) {
    const wide = /^x86:LE:64/.test(lang), n = wide ? 8 : 4;
    for (let i = 0; i < 16; i++) { if (wide || [0, 2, 3, 4].includes(i)) out.registers.set(`CR${i}`, n); if (wide || i < 8) out.registers.set(`DR${i}`, n); if (!wide && i < 8) out.registers.set(`TR${i}`, 4); }
    out.registers.set('XCR0', 8);
  } else {
    let s: Sleigh; try { s = Sleigh.get(language(lang).id); } catch { return out; }
    for (const sp of s.spaces) {
      if (sp?.kind !== 'proc' || INNER.test(sp.name) || sp.index === s.registerSpace) continue;
      const core = CORE.find(([re, n]) => n === sp.name && re.test(lang))?.[2];
      if (PORTS.test(sp.name)) { out.global += `<range space="${sp.name}"/>`; out.replace.push(sp.name); out.changing += `<range space="${sp.name}"/>`; }
      else if (core) { const end = 2 ** (8 * sp.size) - 1; let at = 0; out.replace.push(sp.name); for (const [a, b] of [...core, [end + 1, end + 1] as [number, number]]) { if (a > at) out.global += `<range space="${sp.name}" first="0x${at.toString(16)}" last="0x${(a - 1).toString(16)}"/>`; at = b + 1; } }
      else if (sp.index !== s.codeSpace.index) out.spaces.push(sp.name);
    }
    const [, re, calm] = CONTROL.find(([l]) => l.test(lang)) ?? []; if (re) for (const [n, r] of s.registers) if (r.space === s.registerSpace) { if (re.test(n)) out.registers.set(n, r.size); else if (calm?.test(n)) { inside.push([n, r.size]); out.global += `<register name="${n}"/>`; } }
    // LoongArch: the control registers follow each other, from CRMD
    if (/^Loongarch/i.test(lang)) { const a = s.registers.get('crmd'); if (a) for (const [n, r] of s.registers) if (r.space === a.space && r.off >= a.off && r.size === a.size) out.registers.set(n, r.size); }
    const seen = KNOWN.find(([l]) => l.test(lang))?.[1];
    for (const [n, r] of s.registers) if (PORTS.test(s.spaces[r.space]?.name ?? '') || seen?.test(n)) inside.push([n, r.size]);
  }
  const list = [...out.registers.keys()].map((n) => `<register name="${n}"/>`).join('');
  out.global += list; out.changing += list;
  for (const [n, size] of inside) out.registers.set(n, size);
  return out;
}

/** Adds these places to a processor (.pspec) or compiler (.cspec) specification. */
export function addPlaces(xml: string, p: Places, kind: 'pspec' | 'cspec'): string {
  if (kind === 'cspec') {
    const own = /<global>([\s\S]*?)<\/global>/.exec(xml)?.[1] ?? '', add = p.global + p.spaces.filter((s) => !own.includes(`space="${s}"`)).map((s) => `<range space="${s}"/>`).join('');
    if (!add) return xml;
    if (!/<global>/.test(xml)) return xml.replace(/<\/data_organization>|(?=<default_proto>)/, (m) => `${m}<global>${add}</global>`);
    return xml.replace(/<global>([\s\S]*?)<\/global>/, (_, g: string) => `<global>${g.replace(/<range\b[^>]*?space="([^"]+)"[^>]*?(?:\/>|>\s*<\/range>)/g, (m, s: string) => (p.replace.includes(s) ? '' : m))}${add}</global>`);
  }
  // A value given at the start of every function would look like a write
  xml = xml.replace(/<tracked_set\b[\s\S]*?<\/tracked_set>/g, (t) => t.replace(/<set\b[^>]*?name="([^"]+)"[^>]*?(?:\/>|>\s*<\/set>)/g, (m, n: string) => (p.registers.has(n) ? '' : m)));
  if (!p.changing) return xml;
  return /<\/volatile>/.test(xml) ? xml.replace(/<\/volatile>/, `${p.changing}</volatile>`) : xml.replace(/<\/processor_spec>/, `<volatile outputop="write_volatile" inputop="read_volatile">${p.changing}</volatile></processor_spec>`);
}
