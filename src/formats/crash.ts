// ELF memory dumps (core): process, signal, threads, registers, mapped files, stack.
import { Bin } from '../util/bin.ts';
import { parseElf, isElf } from './elf.ts';

const SIG = ['', 'SIGHUP', 'SIGINT', 'SIGQUIT', 'SIGILL', 'SIGTRAP', 'SIGABRT', 'SIGBUS', 'SIGFPE', 'SIGKILL', 'SIGUSR1', 'SIGSEGV', 'SIGUSR2', 'SIGPIPE', 'SIGALRM', 'SIGTERM', 'SIGSTKFLT', 'SIGCHLD', 'SIGCONT', 'SIGSTOP', 'SIGTSTP', 'SIGTTIN', 'SIGTTOU', 'SIGURG', 'SIGXCPU', 'SIGXFSZ', 'SIGVTALRM', 'SIGPROF', 'SIGWINCH', 'SIGIO', 'SIGPWR', 'SIGSYS'];
const CODE: Record<string, Record<number, string>> = {
  SIGSEGV: { 1: 'address not mapped', 2: 'insufficient permissions', 3: 'bounds check', 4: 'protection key' }, SIGBUS: { 1: 'alignment', 2: 'physical address missing', 3: 'hardware error' }, SIGFPE: { 1: 'integer division by zero', 2: 'integer overflow', 3: 'floating-point division by zero' }, SIGILL: { 1: 'illegal instruction', 2: 'illegal operand', 5: 'privileged instruction' }, SIGTRAP: { 1: 'breakpoint', 2: 'single step' },
};
const AT: Record<number, string> = { 3: 'PHDR', 5: 'PHNUM', 6: 'PAGESZ', 7: 'BASE', 9: 'ENTRY', 11: 'UID', 12: 'EUID', 13: 'GID', 14: 'EGID', 15: 'PLATFORM', 16: 'HWCAP', 17: 'CLKTCK', 23: 'SECURE', 25: 'RANDOM', 26: 'HWCAP2', 31: 'EXECFN', 33: 'SYSINFO_EHDR' };
const range = (p: string, n: number) => Array.from({ length: n }, (_, i) => p + i);
/** Order of the pr_reg registers per ELF machine, and names of the key registers. */
const REGS: Record<number, { names: string[]; pc: string; sp: string; fp?: string }> = {
  62: { names: 'r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs'.split(' '), pc: 'rip', sp: 'rsp', fp: 'rbp' },
  3: { names: 'ebx ecx edx esi edi ebp eax ds es fs gs orig_eax eip cs eflags esp ss'.split(' '), pc: 'eip', sp: 'esp', fp: 'ebp' },
  183: { names: [...range('x', 31), 'sp', 'pc', 'pstate'], pc: 'pc', sp: 'sp', fp: 'x29' },
  40: { names: [...range('r', 13), 'sp', 'lr', 'pc', 'cpsr', 'orig_r0'], pc: 'pc', sp: 'sp', fp: 'r11' },
  243: { names: 'pc ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6'.split(' '), pc: 'pc', sp: 'sp', fp: 's0' },
  21: { names: [...range('r', 32), 'nip', 'msr', 'orig_r3', 'ctr', 'link', 'xer', 'ccr', 'softe', 'trap', 'dar', 'dsisr', 'result'], pc: 'nip', sp: 'r1' },
  20: { names: [...range('r', 32), 'nip', 'msr', 'orig_r3', 'ctr', 'link', 'xer', 'ccr', 'mq', 'trap', 'dar', 'dsisr', 'result'], pc: 'nip', sp: 'r1' },
  22: { names: ['psw_mask', 'psw_address', ...range('r', 16), ...range('a', 16), 'orig_r2'], pc: 'psw_address', sp: 'r15' },
  258: { names: [...range('r', 32), 'orig_a0', 'pc', 'badv'], pc: 'pc', sp: 'r3', fp: 'r22' },
  8: { names: [...range('_', 6), ...range('r', 32), 'lo', 'hi', 'pc', 'badvaddr', 'status', 'cause'], pc: 'pc', sp: 'r29', fp: 'r30' },
};

export function isCore(b: Uint8Array): boolean { return isElf(b) && new DataView(b.buffer, b.byteOffset).getUint16(16, b[5] !== 2) === 4; }

interface MapFile { start: bigint; end: bigint; off: bigint; path: string }
export function elfCore(data: Buffer): any { try { return core(data); } catch (e: any) { if (e instanceof RangeError || e instanceof TypeError) throw new Error('Truncated or damaged memory dump'); throw e; } }
function core(data: Buffer): any {
  const e = parseElf(data, { entropies: false }), is64 = e.is64, P = is64 ? 8 : 4, b = new Bin(data, e.le);
  const word = (o: number): bigint => (is64 ? b.u64(o) : BigInt(b.u32(o))), hx = (v: bigint | number) => '0x' + v.toString(16);
  const loads = e.segments.filter((s) => s.type === 1);
  const read = (va: bigint, n: number): Buffer | null => { for (const s of loads) { const v = BigInt(s.vaddr); if (va >= v && va + BigInt(n) <= v + BigInt(s.filesz)) return b.slice(s.off + Number(va - v), n); } return null; };
  const ptrAt = (va: bigint): bigint | null => { const d = read(va, P); return d ? (is64 ? (e.le ? d.readBigUInt64LE(0) : d.readBigUInt64BE(0)) : BigInt(e.le ? d.readUInt32LE(0) : d.readUInt32BE(0))) : null; };
  const spec = REGS[e.machine], threads: any[] = [], files: MapFile[] = [], auxv: Record<string, string> = {}, out: any = {};
  let sigAddr: string | undefined;
  for (const seg of e.segments) {
    if (seg.type !== 4) continue;
    for (let o = seg.off, end = Math.min(data.length, seg.off + seg.filesz); o + 12 <= end;) {
      const ns = b.u32(o), ds = b.u32(o + 4), ty = b.u32(o + 8), name = b.fixstr(o + 12, ns), d = o + 12 + ((ns + 3) & ~3), next = d + ((ds + 3) & ~3);
      if (next > end + 4 || !b.has(d, Math.min(ds, 1))) break;
      if (name === 'CORE' && ty === 1 && ds >= (is64 ? 120 : 76)) { // NT_PRSTATUS
        const t: any = { thread: b.u32(d + (is64 ? 32 : 24)), signal: SIG[b.u16(d + 12)] ?? b.u16(d + 12) }, ro = d + (is64 ? 112 : 72);
        if (spec) { t.registers = {}; spec.names.forEach((n, i) => { if (ro + (i + 1) * P <= d + ds && !n.startsWith('_')) t.registers[n] = hx(word(ro + i * P)); }); t.pc = t.registers[spec.pc]; t.sp = t.registers[spec.sp]; if (spec.fp) t.fp = t.registers[spec.fp]; }
        threads.push(t);
      } else if (name === 'CORE' && ty === 3) { // NT_PRPSINFO
        const n16 = !is64 && (e.machine === 3 || e.machine === 40), q = is64 ? 16 : 8, w = n16 ? 2 : 4, pid = q + 2 * w;
        out.process = { name: b.fixstr(d + pid + 16, 16), command: b.fixstr(d + pid + 32, 80).trim(), pid: b.u32(d + pid), parent: b.u32(d + pid + 4), uid: w === 2 ? b.u16(d + q) : b.u32(d + q), gid: w === 2 ? b.u16(d + q + w) : b.u32(d + q + w), state: String.fromCharCode(data[d + 1]) };
      } else if (name === 'CORE' && ty === 0x53494749) { // NT_SIGINFO
        const s = b.u32(d), c = b.i32(d + 8), n = SIG[s] ?? String(s);
        if (['SIGSEGV', 'SIGBUS', 'SIGILL', 'SIGFPE', 'SIGTRAP'].includes(n)) sigAddr = hx(word(d + (is64 ? 16 : 12)));
        out.signal = { name: n, code: c, meaning: CODE[n]?.[c] ?? (c === 0 ? 'sent by kill()' : c === -6 ? 'sent by tgkill() (abort)' : c === 128 ? 'sent by the kernel' : ''), address: sigAddr };
      } else if (name === 'CORE' && ty === 6) for (let p = d; p + 2 * P <= d + ds; p += 2 * P) { const k = Number(word(p)); if (!k) break; if (AT[k]) auxv[AT[k]] = hx(word(p + P)); }
      else if (name === 'CORE' && ty === 0x46494c45) { // NT_FILE
        const n = Number(word(d)), page = word(d + P);
        let s = d + 2 * P + n * 3 * P;
        for (let i = 0; i < Math.min(n, 65536) && s < d + ds; i++) { const q = d + 2 * P + i * 3 * P, path = b.cstr(s, 4096, 'utf8'); s += Buffer.byteLength(path) + 1; files.push({ start: word(q), end: word(q + P), off: word(q + 2 * P) * page, path }); }
      }
      o = next;
    }
  }
  const modBase = new Map<string, bigint>();
  for (const f of files) { const c = modBase.get(f.path); if (c === undefined || f.start < c) modBase.set(f.path, f.start); }
  const exec = (v: bigint): boolean => { for (const s of loads) { const a = BigInt(s.vaddr); if (v >= a && v < a + BigInt(s.memsz)) return !!(s.flags & 1); } return false; };
  const where = (v: bigint): string | undefined => { for (const f of files) if (v >= f.start && v < f.end) return `${f.path.split('/').pop()} + ${hx(v - f.start + f.off)}`; return exec(v) ? 'executable memory without a file' : undefined; };
  for (const t of threads) {
    if (!t.pc) continue;
    t.pc_in = where(BigInt(t.pc));
    if (t.registers?.lr ?? t.registers?.x30 ?? t.registers?.ra) { const v = BigInt(t.registers.lr ?? t.registers.x30 ?? t.registers.ra); t.return_address = `${hx(v)} ${where(v) ?? ''}`.trim(); }
    // Chain of frames (frame pointer), then stack words that point to code
    const frames: string[] = [];
    if (t.fp) {
      let fp = BigInt(t.fp);
      const riscv = e.machine === 243;
      for (let i = 0; i < 64 && fp; i++) { const nx = ptrAt(riscv ? fp - 16n : fp), ra = ptrAt(riscv ? fp - 8n : fp + BigInt(P)); if (nx === null || ra === null || !exec(ra)) break; frames.push(`${hx(ra)} ${where(ra) ?? ''}`.trim()); if (nx <= fp) break; fp = nx; }
    }
    if (frames.length) t.call_stack = frames;
    else if (t.sp) { const l: string[] = []; let sp = BigInt(t.sp); for (let i = 0; i < 512 && l.length < 24; i++, sp += BigInt(P)) { const v = ptrAt(sp); if (v === null) break; if (exec(v)) l.push(`${hx(v)} ${where(v) ?? ''} (stack ${hx(sp)})`.replace(/ {2}/, ' ')); } if (l.length) t.stack_candidates = l; }
  }
  const mods = [...modBase].map(([path, base]) => { const id = (() => { const h = read(base, 64); if (!h || h.readUInt32BE(0) !== 0x7f454c46) return undefined; return true; })(); return { file: path, base: hx(base), end: hx(files.filter((f) => f.path === path).reduce((m, f) => (f.end > m ? f.end : m), 0n)), header_present: id ? 'yes' : 'no' }; });
  const sz = loads.reduce((s, q) => s + q.filesz, 0);
  return { format: `${is64 ? 64 : 32}-bit ELF memory dump, ${e.machineName}`, ...out, threads: threads.length, faulting_thread: threads[0], other_threads: threads.slice(1, 200).map((t) => ({ thread: t.thread, signal: t.signal, pc: t.pc, pc_in: t.pc_in })), auxv, modules: mods, memory: { segments: loads.length, present_bytes: sz, total_bytes: loads.reduce((s, q) => s + q.memsz, 0) }, ...(spec ? {} : { note: 'register layout unknown for this processor' }) };
}
