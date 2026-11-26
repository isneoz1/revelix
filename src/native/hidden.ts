// Chaînes cachées : construites sur la pile octet par octet (x86, x64), ou masquées par un XOR / une addition d'un octet.
import { decodeX86, newInsn, FLOW } from './x86.ts';
import type { Program } from './program.ts';
import type { Func } from './analyze.ts';

/** Opérande mémoire [base + déplacement] d'une écriture « mov », préfixes et REX compris. */
interface Mov { base: number; disp: number; size: number; imm?: number; src?: number }
function parseMov(d: Uint8Array, o: number, bits: number): Mov | null {
  let q = o, op66 = false, rex = 0;
  for (;;) {
    const c = d[q];
    if (c === 0x66) op66 = true; else if (c === 0xf0 || c === 0xf2 || c === 0xf3 || c === 0x2e || c === 0x36 || c === 0x3e || c === 0x26 || c === 0x64 || c === 0x65) { /* préfixe */ } else if (c === 0x67) return null; else break;
    q++;
  }
  if (bits === 64 && d[q] >= 0x40 && d[q] <= 0x4f) rex = d[q++];
  const c = d[q++];
  if (c !== 0xc6 && c !== 0xc7 && c !== 0x88 && c !== 0x89) return null;
  const m = d[q++], mod = m >> 6, reg = ((m >> 3) & 7) | (rex & 4 ? 8 : 0);
  if (mod === 3 || ((c === 0xc6 || c === 0xc7) && (m >> 3) & 7)) return null;
  let base = (m & 7) | (rex & 1 ? 8 : 0), disp = 0;
  if ((m & 7) === 4) { const s = d[q++]; if (((s >> 3) & 7) !== 4 || rex & 2) return null; base = (s & 7) | (rex & 1 ? 8 : 0); if ((s & 7) === 5 && mod === 0) return null; }
  else if ((m & 7) === 5 && mod === 0) return null;
  if (mod === 1) disp = (d[q++] << 24) >> 24;
  else if (mod === 2) { disp = d[q] | (d[q + 1] << 8) | (d[q + 2] << 16) | (d[q + 3] << 24); q += 4; }
  if (base !== 4 && base !== 5) return null; // pile : rsp/esp ou rbp/ebp
  const size = c === 0xc6 || c === 0x88 ? 1 : op66 ? 2 : rex & 8 ? 8 : 4;
  if (c === 0x88 || c === 0x89) return { base, disp, size, src: reg };
  const imm = size === 1 ? d[q] : size === 2 ? d[q] | (d[q + 1] << 8) : (d[q] | (d[q + 1] << 8) | (d[q + 2] << 16) | (d[q + 3] << 24)) >>> 0;
  return { base, disp, size, imm };
}
const PRINT = (c: number) => (c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13;

export interface StackString { func: number; at: number; text: string; wide: boolean }
/** Écritures d'immédiats (et de registres fraîchement chargés) dans le cadre de pile, rassemblées en chaînes. */
export function stackStrings(p: Program, f: Func, min = 4): StackString[] {
  const cpu = p.arch.cpu;
  if (cpu !== 'x86' && cpu !== 'x64') return [];
  const bits = cpu === 'x64' ? 64 : 32, insn = newInsn(), out: StackString[] = [];
  for (const b of [...f.blocks].sort((x, y) => x.start - y.start)) {
    const frames = [new Map<number, [number, number]>(), new Map<number, [number, number]>()]; // base rsp, base rbp : décalage → [octet, adresse]
    const regs = new Map<number, number>();
    let pushes = 0, pushAt = -1;
    const s = p.seg(b.start);
    if (!s) continue;
    // Vraisemblance d'un texte : surtout des lettres et chiffres, une voyelle, plus de deux caractères distincts
    const textual = (s0: string) => {
      const s = s0.replace(/[\r\n]+$/, '');
      if (!/[A-Za-z]{2}/.test(s) || new Set(s).size <= 2 || !/[aeiouyAEIOUY]/.test(s) || /[\r\n\t]/.test(s.trim())) return false;
      if (s.length <= 6) return /^[A-Za-z0-9 ._:/%-]+$/.test(s);
      return (s.match(/[A-Za-z0-9 ]/g) ?? []).length >= 0.7 * s.length;
    };
    const emit = (txt: string, at: number, wide: boolean) => { if (txt.length >= min && textual(txt)) out.push({ func: f.addr, at, text: txt, wide }); };
    const flush = () => {
      for (const fr of frames) {
        const offs = [...fr.keys()].sort((x, y) => x - y), groups: number[][] = [];
        for (const k of offs) { const g = groups[groups.length - 1]; if (g && k === g[g.length - 1] + 1) g.push(k); else groups.push([k]); }
        for (const g of groups) {
          const v = g.map((k) => fr.get(k)![0]), at = g.map((k) => fr.get(k)![1]);
          for (let i = 0; i < v.length;) {
            // UTF-16 : caractère imprimable puis zéro, répétés
            let j = i;
            while (j + 1 < v.length && PRINT(v[j]) && v[j + 1] === 0) j += 2;
            if ((j - i) / 2 >= min) { emit(String.fromCharCode(...v.slice(i, j).filter((_, k) => k % 2 === 0)), Math.min(...at.slice(i, j)), true); i = j; continue; }
            j = i;
            while (j < v.length && PRINT(v[j])) j++;
            if (j > i) { emit(String.fromCharCode(...v.slice(i, j)), Math.min(...at.slice(i, j)), false); i = j; } else i++;
          }
        }
        fr.clear();
      }
    };
    for (let a = b.start; a < b.end;) {
      const o = a - s.start;
      if (o >= s.data.length || !decodeX86(s.data, o, bits, insn)) break;
      const c = s.data[o + ((s.data[o] >= 0x40 && s.data[o] <= 0x4f && bits === 64) ? 1 : 0)];
      // mov reg, imm32 : valeur connue d'un registre
      if (c >= 0xb8 && c <= 0xbf && insn.immSize === 4) { const rx = bits === 64 && s.data[o] >= 0x40 && s.data[o] <= 0x4f && s.data[o] & 1 ? 8 : 0; regs.set((c & 7) | rx, insn.imm); }
      // push imm32 (32 bits) : chaîne empilée à l'envers
      else if (bits === 32 && c === 0x68 && insn.immSize === 4) { pushes++; if (pushAt < 0) pushAt = a; const v = insn.imm; for (let k = 0; k < 4; k++) frames[0].set(-4 * pushes + k, [(v >>> (8 * k)) & 255, a]); }
      else {
        const m = parseMov(s.data, o, bits);
        if (m) {
          const v = m.imm ?? (m.src !== undefined ? regs.get(m.src) : undefined);
          const fr = frames[m.base === 4 ? 0 : 1];
          if (v !== undefined) for (let k = 0; k < Math.min(m.size, 4); k++) fr.set(m.disp + k, [(v >>> (8 * k)) & 255, a]);
          if (v !== undefined && m.size === 8) for (let k = 4; k < 8; k++) fr.set(m.disp + k, [v & 0x80000000 && m.imm !== undefined ? 0xff : 0, a]);
        } else if (insn.flow === FLOW.CALL || insn.flow === FLOW.CALLI) { flush(); regs.clear(); pushes = 0; pushAt = -1; }
      }
      a += insn.len;
    }
    flush();
  }
  return out;
}

/** Marqueurs recherchés une fois masqués : adresses, chemins, API, en-têtes. */
const MARKERS = ['http://', 'https://', 'This program', '.dll\0', '.exe\0', '32.dll', 'kernel32', 'KERNEL32', 'ntdll.', 'Software\\', 'SOFTWARE\\', 'CurrentVersion', 'cmd.exe', 'powershell', 'rundll32', 'LoadLibrary', 'GetProcAddress', 'VirtualAlloc', 'CreateProcess', 'User-Agent', 'Mozilla/', '\\System32', 'password', '<html', '/bin/sh', '/proc/', '/etc/passwd'];
export interface XorHit { off: number; method: 'xor' | 'add'; key: number; marker: string; text: string }
/** XOR ou addition d'un octet : la différence entre octets voisins ne dépend pas de la clé, une recherche suffit par marqueur. */
export function xorSearch(b: Uint8Array, opts: { min?: number; max?: number } = {}): XorHit[] {
  const n = Math.min(b.length, 64 << 20), min = opts.min ?? 6, max = opts.max ?? 400, out: XorHit[] = [], seen = new Set<string>();
  if (n < 8) return out;
  const dx = Buffer.alloc(n - 1), ds = Buffer.alloc(n - 1);
  for (let i = 0; i + 1 < n; i++) { dx[i] = b[i] ^ b[i + 1]; ds[i] = (b[i + 1] - b[i]) & 255; }
  for (const mk of MARKERS) {
    const m = Buffer.from(mk, 'latin1'), px = Buffer.alloc(m.length - 1), ps = Buffer.alloc(m.length - 1);
    for (let i = 0; i + 1 < m.length; i++) { px[i] = m[i] ^ m[i + 1]; ps[i] = (m[i + 1] - m[i]) & 255; }
    for (const [method, diff, pat] of [['xor', dx, px], ['add', ds, ps]] as const) {
      for (let at = diff.indexOf(pat); at >= 0 && out.length < max; at = diff.indexOf(pat, at + 1)) {
        const key = method === 'xor' ? b[at] ^ m[0] : (b[at] - m[0]) & 255;
        if (key === 0) continue; // texte en clair : déjà vu par strings
        const dec = (i: number) => (method === 'xor' ? b[i] ^ key : (b[i] - key) & 255);
        let s0 = at, e0 = at + m.length;
        while (s0 > 0 && at - s0 < 64 && PRINT(dec(s0 - 1))) s0--;
        while (e0 < n && e0 - at < 1024 && PRINT(dec(e0))) e0++;
        // Remplissage répété avant le texte (octets identiques) : écarté de l'aperçu
        while (s0 + 8 < at && dec(s0) === dec(s0 + 1) && dec(s0) === dec(s0 + 7)) s0++;
        while (e0 - 8 > at + m.length && dec(e0 - 1) === dec(e0 - 2) && dec(e0 - 1) === dec(e0 - 8)) e0--;
        if (e0 - s0 < min) continue;
        // Texte varié : quelques caractères répétés viennent de données (tables, remplissage), pas d'un texte masqué
        const freq = new Map<number, number>();
        for (let i = s0; i < e0; i++) { const ch = dec(i); freq.set(ch, (freq.get(ch) ?? 0) + 1); }
        if (freq.size < 6 || Math.max(...freq.values()) > 0.4 * (e0 - s0)) continue;
        const k = `${method}${key}:${s0}`;
        if (seen.has(k)) continue;
        seen.add(k);
        let text = '';
        for (let i = s0; i < e0; i++) text += String.fromCharCode(dec(i));
        out.push({ off: s0, method, key, marker: mk, text });
      }
    }
  }
  return out.sort((x, y) => x.off - y.off);
}
