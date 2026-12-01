// Appels système directs dans le code natif : instruction (syscall, svc, ecall, sc…) repérée par ses octets, confirmée
// par le désassemblage, puis numéro retrouvé en remontant jusqu'au chargement du registre, et nommé d'après les tables
// du noyau Linux, de XNU (macOS) ; sous Windows, le numéro de service seul (il change d'une version à l'autre).
import type { Program } from './program.ts';
import type { Analysis } from './analyze.ts';
import { disassemble, type AsmLine } from './disasm.ts';
import { SYSCALL_TABLES } from './syscalltab.ts';

export interface SysAbi { key: string; label: string; regs: string[]; offset: number; align: number }
export interface SysSite { at: number; func: string; nr: number | null; name: string; how: string }

/** Système et convention d'appel de la cible ; null si elle ne fait pas d'appel système reconnaissable. */
export function sysAbi(p: Program): SysAbi | null {
  const lang = p.arch.lang.toLowerCase(), cpu = p.arch.cpu;
  const os = p.pe ? 'windows' : p.macho ? 'macos' : p.elf ? (/freebsd|netbsd|openbsd|solaris/i.test(p.elf.osabi) ? 'bsd' : 'linux') : 'linux';
  if (os === 'bsd') return null;
  if (os === 'windows') return cpu === 'x64' || cpu === 'x86' ? { key: 'windows', label: `Windows ${cpu === 'x64' ? 'x64' : 'x86'} (numéro de service seul : il change avec la version)`, regs: ['eax', 'rax'], offset: 0, align: 1 } : null;
  if (os === 'macos') {
    if (cpu === 'x64') return { key: 'macos', label: 'macOS x86-64 (XNU)', regs: ['eax', 'rax'], offset: 0x2000000, align: 1 };
    if (cpu === 'arm64') return { key: 'macos', label: 'macOS arm64 (XNU)', regs: ['x16', 'w16'], offset: 0, align: 4 };
    return null;
  }
  if (cpu === 'x64') return { key: 'linux-x86_64', label: 'Linux x86-64', regs: ['eax', 'rax'], offset: 0, align: 1 };
  if (cpu === 'x86') return { key: 'linux-i386', label: 'Linux i386', regs: ['eax'], offset: 0, align: 1 };
  if (cpu === 'arm64') return { key: 'linux-arm64', label: 'Linux arm64', regs: ['x8', 'w8'], offset: 0, align: 4 };
  if (cpu === 'arm') return { key: 'linux-arm', label: 'Linux ARM (EABI)', regs: ['r7'], offset: 0, align: 2 };
  if (/^riscv/.test(lang)) return { key: 'linux-riscv64', label: 'Linux RISC-V 64', regs: ['a7', 'x17'], offset: 0, align: 2 };
  if (/^mips/.test(lang)) return p.arch.bits === 64 ? { key: 'linux-mips-n64', label: 'Linux MIPS n64', regs: ['v0', '$v0', '$2'], offset: 0, align: 4 } : { key: 'linux-mips-o32', label: 'Linux MIPS o32', regs: ['v0', '$v0', '$2'], offset: 0, align: 4 };
  if (/^powerpc/.test(lang)) return { key: p.arch.bits === 64 ? 'linux-ppc64' : 'linux-ppc32', label: `Linux PowerPC ${p.arch.bits}`, regs: ['r0'], offset: 0, align: 4 };
  if (/^loongarch/.test(lang)) return { key: 'linux-loongarch64', label: 'Linux LoongArch 64', regs: ['a7', '$a7', 'r11', '$r11'], offset: 0, align: 4 };
  return null;
}
const names = new Map<string, string[]>();
export function sysName(key: string, nr: number): string {
  const t = SYSCALL_TABLES[key];
  if (!t) return '';
  let l = names.get(key);
  if (!l) { l = t.names.split(','); names.set(key, l); }
  return l[nr - t.base] ?? '';
}

/** Adresses candidates : motifs d'octets de l'instruction d'appel système, dans les segments exécutables. */
function candidates(p: Program, abi: SysAbi): number[] {
  const out: number[] = [], lang = p.arch.lang.toLowerCase(), le = p.arch.le;
  for (const s of p.segs) {
    if (!s.x || !s.data.length) continue;
    const d = s.data, w32 = (o: number) => (le ? (d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24)) >>> 0 : ((d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3]) >>> 0);
    // Masques ramenés en non signé (>>> 0) : en JavaScript, a & b rend un entier signé
    const is = (w: number, mask: number, v: number) => ((w & mask) >>> 0) === v;
    for (let o = 0; o + 2 <= d.length; o += abi.align) {
      let hit = false;
      if (p.arch.cpu === 'x64' || p.arch.cpu === 'x86') hit = (d[o] === 0x0f && (d[o + 1] === 0x05 || d[o + 1] === 0x34)) || (d[o] === 0xcd && (d[o + 1] === 0x80 || d[o + 1] === 0x2e));
      else if (p.arch.cpu === 'arm64') hit = o + 4 <= d.length && is(w32(o), 0xffe0001f, 0xd4000001);
      else if (p.arch.cpu === 'arm') {
        // ARM : svc #0 (EABI) ou svc #0x900000+n (OABI) ; Thumb : svc #0
        const h = le ? d[o] | (d[o + 1] << 8) : (d[o] << 8) | d[o + 1];
        hit = (o % 4 === 0 && o + 4 <= d.length && (w32(o) === 0xef000000 || is(w32(o), 0xfff00000, 0xef900000))) || h === 0xdf00;
      } else if (o + 4 <= d.length) {
        const w = w32(o);
        if (/^mips/.test(lang)) hit = is(w, 0xfc00003f, 0x0000000c);
        else if (/^riscv/.test(lang)) hit = w === 0x00000073;
        else if (/^powerpc/.test(lang)) hit = w === 0x44000002;
        else if (/^loongarch/.test(lang)) hit = is(w, 0xffff8000, 0x002b0000);
      }
      if (hit) out.push(s.start + o);
    }
  }
  return out;
}
const SYS_MN = /^(?:syscall|sysenter|int|svc|swi|ecall|sc)\b/;
const num = (s: string): number | null => { const m = /^#?\s*(-?)(0x[0-9a-f]+|\d+)$/i.exec(s.trim()); return m ? (m[1] ? -1 : 1) * Number(m[2]) : null; };
/** Numéro de l'appel : dernière écriture du registre avant l'instruction, dans le même bloc (immédiat seulement). */
function backtrack(lines: AsmLine[], k: number, abi: SysAbi): { nr: number | null; how: string } {
  const isReg = (r: string) => abi.regs.includes(r.replace(/^\$/, '').toLowerCase()) || abi.regs.includes(r.toLowerCase());
  for (let j = k - 1; j >= Math.max(0, k - 24); j--) {
    const t = lines[j].text.trim().toLowerCase(), sp = t.search(/\s/), mn = sp < 0 ? t : t.slice(0, sp), ops = sp < 0 ? [] : t.slice(sp + 1).split(',').map((x) => x.trim());
    if (/^(?:call|bl|blr|blx|jal|jalr|jirl|bctrl)\b/.test(mn)) return { nr: null, how: 'registre écrasé par un appel' };
    if (!ops.length) continue;
    const dest = ops[0].replace(/^(?:dword|qword)\s+ptr\s+/, '');
    // Instruction qui n'écrit pas le registre du numéro : on remonte encore
    if (!isReg(dest)) continue;
    if (/^(?:xor|eor|sub)$/.test(mn) && ops.length === 2 && isReg(ops[1])) return { nr: 0, how: `${mn} (zéro)` };
    if (/^pop$/.test(mn) && j > 0) { const q = lines[j - 1].text.trim().toLowerCase(), m = /^push\s+(\S+)$/.exec(q); const v = m ? num(m[1]) : null; return v !== null ? { nr: v, how: 'push / pop' } : { nr: null, how: 'valeur calculée' }; }
    if (/^(?:mov|movz|movw|movs|mov\.w|li|c\.li|li\.w|li\.d)$/.test(mn) && ops.length >= 2) { const v = num(ops[ops.length - 1]); if (v !== null) return { nr: v, how: 'immédiat' }; return { nr: null, how: 'valeur calculée' }; }
    if (/^(?:addiu|addi|daddiu|ori|addi\.w|addi\.d|c\.addi)$/.test(mn) && ops.length === 3 && /^(?:\$?zero|\$?0|r0|x0)$/.test(ops[1])) { const v = num(ops[2]); if (v !== null) return { nr: v, how: 'immédiat' }; }
    return { nr: null, how: 'valeur calculée' };
  }
  return { nr: null, how: 'valeur hors du bloc' };
}
/** Appels système directs de la cible. */
export function findSyscalls(p: Program, an: Analysis, signal?: AbortSignal): { abi: SysAbi | null; sites: SysSite[]; outside: number } {
  const abi = sysAbi(p);
  if (!abi) return { abi, sites: [], outside: 0 };
  const sites: SysSite[] = [], blocks = new Map<number, AsmLine[]>();
  let outside = 0;
  for (const at of candidates(p, abi)) {
    if (signal?.aborted) break;
    const f = an.containing(at), b = f?.blocks.find((q) => at >= q.start && at < q.end);
    if (!f || !b) { outside++; continue; }
    let lines = blocks.get(b.start);
    if (!lines) { try { lines = disassemble(p, an, b.start, { end: b.end, thumb: an.isThumb(f.addr) }); } catch { lines = []; } blocks.set(b.start, lines); }
    const k = lines.findIndex((l) => l.addr === at);
    if (k < 0 || !SYS_MN.test(lines[k].text.trim().toLowerCase())) continue;
    // int : seulement 0x80 (Linux) et 0x2e (Windows) ; svc #0x80 = macOS arm64, svc #0 = Linux
    const t = lines[k].text.trim().toLowerCase();
    if (/^int\b/.test(t) && !/0x80|0x2e/.test(t)) continue;
    // ARM OABI : numéro dans l'instruction (svc #0x900000 + n)
    const oabi = abi.key === 'linux-arm' ? /(?:svc|swi)\s+#?0x9([0-9a-f]{5})\b/.exec(t) : null;
    const r = oabi ? { nr: parseInt(oabi[1], 16), how: 'OABI (numéro dans l’instruction)' } : backtrack(lines, k, abi), nr = r.nr === null ? null : r.nr - (abi.offset && r.nr >= abi.offset ? abi.offset : 0);
    sites.push({ at, func: an.display(f), nr, name: nr === null || abi.key === 'windows' ? '' : sysName(abi.key, nr), how: r.how });
  }
  return { abi, sites, outside };
}

/** Appels qui méritent l'attention d'un analyste (et technique ATT&CK quand elle est nette). */
export const SENSITIVE: Record<string, { note: string; attack?: string }> = {
  ptrace: { note: 'observe ou modifie un autre processus', attack: 'T1055.008 Process Injection: Ptrace System Calls' },
  process_vm_writev: { note: 'écrit dans la mémoire d’un autre processus', attack: 'T1055 Process Injection' },
  process_vm_readv: { note: 'lit la mémoire d’un autre processus' },
  init_module: { note: 'charge un module du noyau', attack: 'T1547.006 Boot or Logon Autostart Execution: Kernel Modules and Extensions' },
  finit_module: { note: 'charge un module du noyau', attack: 'T1547.006 Boot or Logon Autostart Execution: Kernel Modules and Extensions' },
  delete_module: { note: 'retire un module du noyau' },
  kexec_load: { note: 'remplace le noyau en cours' }, kexec_file_load: { note: 'remplace le noyau en cours' },
  bpf: { note: 'programme eBPF dans le noyau' },
  memfd_create: { note: 'fichier anonyme en mémoire (exécution sans fichier possible)' },
  execve: { note: 'lance un programme' }, execveat: { note: 'lance un programme (souvent depuis un descripteur : exécution sans fichier)' },
  fork: { note: 'crée un processus' }, vfork: { note: 'crée un processus' }, clone: { note: 'crée un processus ou un fil' }, clone3: { note: 'crée un processus ou un fil' },
  socket: { note: 'réseau' }, connect: { note: 'connexion réseau sortante' }, bind: { note: 'écoute réseau' }, listen: { note: 'écoute réseau' }, accept: { note: 'accepte des connexions' }, accept4: { note: 'accepte des connexions' }, socketcall: { note: 'réseau (multiplexé)' },
  setuid: { note: 'change d’identité' }, setgid: { note: 'change de groupe' }, setreuid: { note: 'change d’identité' }, setresuid: { note: 'change d’identité' }, capset: { note: 'change ses privilèges' },
  mount: { note: 'monte un système de fichiers' }, umount2: { note: 'démonte un système de fichiers' }, pivot_root: { note: 'change la racine' }, chroot: { note: 'change la racine' }, unshare: { note: 'nouveaux espaces de noms (conteneurs)' }, setns: { note: 'rejoint un espace de noms' },
  reboot: { note: 'redémarre ou arrête la machine', attack: 'T1529 System Shutdown/Reboot' },
  mprotect: { note: 'change les droits d’une zone mémoire (code rendu exécutable ?)' },
  kill: { note: 'envoie un signal à un processus' }, tkill: { note: 'envoie un signal à un fil' }, tgkill: { note: 'envoie un signal à un fil' },
  personality: { note: 'change le comportement du noyau pour le processus' }, prctl: { note: 'réglages du processus (nom, droits…)' },
};
