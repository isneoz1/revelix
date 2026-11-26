// Fichiers « map » d'éditeur de liens : MSVC (/MAP), IDA (export MAP), GNU ld (-Map), LLVM lld (-Map), Apple ld64 (-map).
// Chaque nom devient un symbole ; ceux qui tombent dans du code deviennent des débuts de fonction.
import type { Program } from './program.ts';

export interface MapEntry { name: string; va?: number; seg?: number; off?: number; size?: number; func?: boolean }
export interface LinkMap { kind: string; entries: MapEntry[]; segs: Map<number, string>; base?: number }

/** Texte lisible contenant l'en-tête d'un des formats connus. */
export function isLinkMap(b: Uint8Array): boolean {
  if (b.length < 32 || b.length > 512 << 20) return false;
  const head = Buffer.from(b.subarray(0, Math.min(b.length, 65536))).toString('latin1');
  if (/[\0-\x08\x0e-\x1f]/.test(head.slice(0, 4096))) return false;
  return /Publics by Value/.test(head) || /Linker script and memory map|^Memory Configuration/m.test(head) || /^\s+VMA\s+LMA\s+Size\s+Align\s+Out\s+In\s+Symbol/m.test(head) || /^# Path: .*\n# Arch: /m.test(head);
}

const HEX = (s: string) => parseInt(s, 16);
export function parseLinkMap(text: string): LinkMap {
  const lines = text.replace(/\r\n?/g, '\n').split('\n'), segs = new Map<number, string>(), entries: MapEntry[] = [];
  // MSVC et IDA : « seg:déplacement  nom  [Rva+Base] [f] [i] [objet] »
  if (/Publics by Value/.test(text)) {
    const base = text.match(/Preferred load address is ([0-9a-f]+)/i);
    for (const l of lines) {
      const s = l.match(/^\s*([0-9a-f]{4}):([0-9a-f]{8,16})\s+([0-9a-f]{8,16})H\s+(\S+)\s+(\w+)\s*$/i);
      if (s) { segs.set(HEX(s[1]), s[4]); continue; }
      const m = l.match(/^\s*([0-9a-f]{4}):([0-9a-f]{8,16})\s+(\S+)(?:\s+([0-9a-f]{8,16}))?(\s+f)?(\s+i)?(?:\s+\S.*)?$/i);
      if (!m || /^(Address|Start)$/i.test(m[3])) continue;
      const seg = HEX(m[1]);
      if (seg === 0) continue; // symboles absolus (__guard_flags…)
      entries.push({ name: m[3], seg, off: HEX(m[2]), va: m[4] ? HEX(m[4]) : undefined, func: m[5] ? true : undefined });
    }
    return { kind: m4(text) ? 'MSVC' : 'IDA', entries, segs, base: base ? HEX(base[1]) : undefined };
  }
  // Apple ld64
  if (/^# Path: /m.test(text)) {
    let inSyms = false;
    for (const l of lines) {
      if (/^# Symbols:/.test(l)) { inSyms = true; continue; }
      if (/^# Dead Stripped Symbols:/.test(l)) inSyms = false;
      if (!inSyms) continue;
      const m = l.match(/^0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+\[\s*\d+\]\s+(.+?)\s*$/i);
      if (m && !/^(literal string|CFString|ltmp\d|l_|L)/.test(m[3])) entries.push({ name: m[3], va: HEX(m[1]), size: HEX(m[2]) });
    }
    return { kind: 'ld64', entries, segs };
  }
  // LLVM lld : colonnes VMA LMA Size Align, puis sortie / entrée / symbole selon l'indentation
  if (/^\s+VMA\s+LMA\s+Size\s+Align\s+Out\s+In\s+Symbol/m.test(text)) {
    for (const l of lines) {
      const m = l.match(/^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)( +)(\S.*?)\s*$/i);
      if (!m || m[5].length < 16 || /:\(|^\.|=/.test(m[6])) continue;
      entries.push({ name: m[6], va: HEX(m[1]), size: HEX(m[3]) || undefined });
    }
    return { kind: 'lld', entries, segs };
  }
  // GNU ld (BFD) : « 0xADRESSE  nom » seul sur sa ligne, sous une section d'entrée
  for (const l of lines) {
    const m = l.match(/^\s{8,}0x([0-9a-f]{4,16})\s+([A-Za-z_.$?@][\w.$@?<>:,~ -]*?)\s*$/i);
    if (!m || /=|PROVIDE|ASSERT|\bALIGN\b|^\./.test(m[2]) || /\s/.test(m[2])) continue;
    entries.push({ name: m[2], va: HEX(m[1]) });
  }
  return { kind: 'GNU ld', entries, segs };
}
const m4 = (t: string) => /Preferred load address is|Rva\+Base/.test(t);

/** Ajoute les noms au programme ; renvoie le nombre de symboles retenus. */
export function applyLinkMap(p: Program, m: LinkMap): { n: number; skipped: number } {
  const delta = m.base !== undefined && p.format === 'PE' ? p.imageBase - m.base : 0;
  const bySeg = (seg: number, off: number): number | undefined => {
    const nm = m.segs.get(seg);
    const s = (nm && p.segs.find((x) => x.name === nm)) || (p.format === 'PE' && p.pe ? p.pe.sections[seg - 1] && p.segs.find((x) => x.name === p.pe!.sections[seg - 1].name) : undefined);
    return s ? s.start + off : undefined;
  };
  let n = 0, skipped = 0;
  for (const e of m.entries) {
    const a = e.va !== undefined && e.va > 0 ? e.va + delta : e.seg !== undefined && e.off !== undefined ? bySeg(e.seg, e.off) : undefined;
    if (a === undefined || !p.mapped(a)) { skipped++; continue; }
    const exec = p.isExec(a), func = e.func ?? exec;
    p.addSym({ addr: a, name: e.name, kind: func && exec ? 'func' : 'data', size: e.size ?? 0, source: 'map' });
    if (func && exec) p.starts.push({ addr: a, end: e.size ? a + e.size : undefined, source: 'map' });
    n++;
  }
  return { n, skipped };
}
