// Direct system calls in native code: instruction (syscall, svc, ecall, sc…) spotted by its bytes, confirmed
// by the disassembly, then the number is found by going back to the loading of the register, and named from the tables
// of the Linux kernel and of XNU (macOS); on Windows, the service number alone (it changes from one version to another).
import type { Program } from './program.ts';
import type { Analysis } from './analyze.ts';
import { disassemble, type AsmLine } from './disasm.ts';
import { SYSCALL_TABLES } from './syscalltab.ts';

export interface SysAbi { key: string; label: string; regs: string[]; offset: number; align: number }
export interface SysSite { at: number; func: string; nr: number | null; name: string; how: string }

/** System and calling convention of the target; null if it makes no recognizable system call. */
export function sysAbi(p: Program): SysAbi | null {
  const lang = p.arch.lang.toLowerCase(), cpu = p.arch.cpu;
  const os = p.pe ? 'windows' : p.macho ? 'macos' : p.elf ? (/freebsd|netbsd|openbsd|solaris/i.test(p.elf.osabi) ? 'bsd' : 'linux') : 'linux';
  if (os === 'bsd') return null;
  if (os === 'windows') return cpu === 'x64' || cpu === 'x86' ? { key: 'windows', label: `Windows ${cpu === 'x64' ? 'x64' : 'x86'} (service number alone: it changes with the version)`, regs: ['eax', 'rax'], offset: 0, align: 1 } : null;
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

/** Candidate addresses: byte patterns of the system call instruction, in the executable segments. */
function candidates(p: Program, abi: SysAbi): number[] {
  const out: number[] = [], lang = p.arch.lang.toLowerCase(), le = p.arch.le;
  for (const s of p.segs) {
    if (!s.x || !s.data.length) continue;
    const d = s.data, w32 = (o: number) => (le ? (d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24)) >>> 0 : ((d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3]) >>> 0);
    // Masks brought back to unsigned (>>> 0): in JavaScript, a & b returns a signed integer
    const is = (w: number, mask: number, v: number) => ((w & mask) >>> 0) === v;
    for (let o = 0; o + 2 <= d.length; o += abi.align) {
      let hit = false;
      if (p.arch.cpu === 'x64' || p.arch.cpu === 'x86') hit = (d[o] === 0x0f && (d[o + 1] === 0x05 || d[o + 1] === 0x34)) || (d[o] === 0xcd && (d[o + 1] === 0x80 || d[o + 1] === 0x2e));
      else if (p.arch.cpu === 'arm64') hit = o + 4 <= d.length && is(w32(o), 0xffe0001f, 0xd4000001);
      else if (p.arch.cpu === 'arm') {
        // ARM: svc #0 (EABI) or svc #0x900000+n (OABI); Thumb: svc #0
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
/** Call number: last write of the register before the instruction, in the same block (immediate only). */
function backtrack(lines: AsmLine[], k: number, abi: SysAbi): { nr: number | null; how: string } {
  const isReg = (r: string) => abi.regs.includes(r.replace(/^\$/, '').toLowerCase()) || abi.regs.includes(r.toLowerCase());
  for (let j = k - 1; j >= Math.max(0, k - 24); j--) {
    const t = lines[j].text.trim().toLowerCase(), sp = t.search(/\s/), mn = sp < 0 ? t : t.slice(0, sp), ops = sp < 0 ? [] : t.slice(sp + 1).split(',').map((x) => x.trim());
    if (/^(?:call|bl|blr|blx|jal|jalr|jirl|bctrl)\b/.test(mn)) return { nr: null, how: 'register overwritten by a call' };
    if (!ops.length) continue;
    const dest = ops[0].replace(/^(?:dword|qword)\s+ptr\s+/, '');
    // Instruction that does not write the number register: keep going back
    if (!isReg(dest)) continue;
    if (/^(?:xor|eor|sub)$/.test(mn) && ops.length === 2 && isReg(ops[1])) return { nr: 0, how: `${mn} (zero)` };
    if (/^pop$/.test(mn) && j > 0) { const q = lines[j - 1].text.trim().toLowerCase(), m = /^push\s+(\S+)$/.exec(q); const v = m ? num(m[1]) : null; return v !== null ? { nr: v, how: 'push / pop' } : { nr: null, how: 'computed value' }; }
    if (/^(?:mov|movz|movw|movs|mov\.w|li|c\.li|li\.w|li\.d)$/.test(mn) && ops.length >= 2) { const v = num(ops[ops.length - 1]); if (v !== null) return { nr: v, how: 'immediate' }; return { nr: null, how: 'computed value' }; }
    if (/^(?:addiu|addi|daddiu|ori|addi\.w|addi\.d|c\.addi)$/.test(mn) && ops.length === 3 && /^(?:\$?zero|\$?0|r0|x0)$/.test(ops[1])) { const v = num(ops[2]); if (v !== null) return { nr: v, how: 'immediate' }; }
    return { nr: null, how: 'computed value' };
  }
  return { nr: null, how: 'value outside the block' };
}
/** Direct system calls of the target. */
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
    // int: only 0x80 (Linux) and 0x2e (Windows); svc #0x80 = macOS arm64, svc #0 = Linux
    const t = lines[k].text.trim().toLowerCase();
    if (/^int\b/.test(t) && !/0x80|0x2e/.test(t)) continue;
    // ARM OABI: number in the instruction (svc #0x900000 + n)
    const oabi = abi.key === 'linux-arm' ? /(?:svc|swi)\s+#?0x9([0-9a-f]{5})\b/.exec(t) : null;
    const r = oabi ? { nr: parseInt(oabi[1], 16), how: 'OABI (number in the instruction)' } : backtrack(lines, k, abi), nr = r.nr === null ? null : r.nr - (abi.offset && r.nr >= abi.offset ? abi.offset : 0);
    sites.push({ at, func: an.display(f), nr, name: nr === null || abi.key === 'windows' ? '' : sysName(abi.key, nr), how: r.how });
  }
  return { abi, sites, outside };
}

/** Calls that deserve the attention of an analyst (and ATT&CK technique when it is clear). */
export const SENSITIVE: Record<string, { note: string; attack?: string }> = {
  ptrace: { note: 'observes or modifies another process', attack: 'T1055.008 Process Injection: Ptrace System Calls' },
  process_vm_writev: { note: 'writes into the memory of another process', attack: 'T1055 Process Injection' },
  process_vm_readv: { note: 'reads the memory of another process' },
  init_module: { note: 'loads a kernel module', attack: 'T1547.006 Boot or Logon Autostart Execution: Kernel Modules and Extensions' },
  finit_module: { note: 'loads a kernel module', attack: 'T1547.006 Boot or Logon Autostart Execution: Kernel Modules and Extensions' },
  delete_module: { note: 'removes a kernel module' },
  kexec_load: { note: 'replaces the running kernel' }, kexec_file_load: { note: 'replaces the running kernel' },
  bpf: { note: 'eBPF program in the kernel' },
  memfd_create: { note: 'anonymous in-memory file (fileless execution possible)' },
  execve: { note: 'launches a program' }, execveat: { note: 'launches a program (often from a descriptor: fileless execution)' },
  fork: { note: 'creates a process' }, vfork: { note: 'creates a process' }, clone: { note: 'creates a process or a thread' }, clone3: { note: 'creates a process or a thread' },
  socket: { note: 'network' }, connect: { note: 'outgoing network connection' }, bind: { note: 'network listening' }, listen: { note: 'network listening' }, accept: { note: 'accepts connections' }, accept4: { note: 'accepts connections' }, socketcall: { note: 'network (multiplexed)' },
  setuid: { note: 'changes identity' }, setgid: { note: 'changes group' }, setreuid: { note: 'changes identity' }, setresuid: { note: 'changes identity' }, capset: { note: 'changes its privileges' },
  mount: { note: 'mounts a file system' }, umount2: { note: 'unmounts a file system' }, pivot_root: { note: 'changes the root' }, chroot: { note: 'changes the root' }, unshare: { note: 'new namespaces (containers)' }, setns: { note: 'joins a namespace' },
  reboot: { note: 'reboots or halts the machine', attack: 'T1529 System Shutdown/Reboot' },
  mprotect: { note: 'changes the permissions of a memory area (code made executable?)' },
  kill: { note: 'sends a signal to a process' }, tkill: { note: 'sends a signal to a thread' }, tgkill: { note: 'sends a signal to a thread' },
  personality: { note: 'changes the behavior of the kernel for the process' }, prctl: { note: 'process settings (name, permissions…)' },
};
