// On 32-bit Windows, most functions remove their arguments from the stack themselves. A simulated function must do it too,
// or everything after it reads the wrong places. How many bytes: what its decorated name, its C++ name or its prototype
// says; when nothing says it, what the program pushed for the call, unless the program cleans the stack itself after it.
import type { Lifted, Sleigh } from '../engines/sleigh/sleigh.ts';
import { demangle } from '../native/demangle.ts';
import type { Program } from '../native/program.ts';

const up4 = (n: number): number => Math.max(4, Math.ceil(n / 4) * 4);
/** Parameters of a list written in C++, at its top level. */
function split(s: string): string[] { const l: string[] = []; let d = 0, from = 0; for (let i = 0; i < s.length; i++) { const c = s[i]; if (c === '<' || c === '(') d++; else if (c === '>' || c === ')') d--; else if (c === ',' && !d) { l.push(s.slice(from, i)); from = i + 1; } } l.push(s.slice(from)); return l.map((x) => x.trim()).filter((x) => x && x !== 'void'); }
/** Bytes of a parameter written in C++; undefined for a structure of unknown size. */
function bytes(p: Program, t: string): number | undefined {
  if (/[*&]\s*(?:const|volatile|__restrict|\s)*$/.test(t) || /\(\s*(?:__\w+\s*)?\*/.test(t) || /^(?:const |volatile )*enum /.test(t)) return 4; const m = /^(?:const |volatile )*(?:struct|class|union) ([\w:]+)$/.exec(t);
  if (m) { const x = p.types.get(m[1]); return x && p.types.size(x) ? up4(p.types.size(x)) : undefined; }
  return /\b(?:double|__int64)\b/.test(t) ? 8 : /^(?:const |volatile )*(?:(?:un)?signed )?(?:char|short|int|long|bool|wchar_t|char8_t|char16_t|char32_t|float|__int8|__int16|__int32)(?: int)?$/.test(t) ? 4 : undefined;
}
/** Bytes a function of 32-bit Windows removes from the stack when it comes back; undefined when nothing says it. */
export function removed(p: Program, name: string): number | undefined {
  const d = /^([_@]?)([^@?]+)@(\d+)$/.exec(name); if (d) return Math.max(0, Number(d[3]) - (d[1] === '@' ? 8 : 0));
  if (name[0] === '?') {
    const m = /\b__(cdecl|stdcall|thiscall|fastcall|pascal)\b.*?(\(.*\))(?:const|volatile|\s)*$/.exec(demangle(name) ?? ''); if (!m) return undefined; if (m[1] === 'cdecl') return 0;
    // the list of the parameters: the last parenthesis of the declaration, back to the one that opens it
    let k = m[2].length - 1, n = 0; for (; k >= 0; k--) { if (m[2][k] === ')') n++; else if (m[2][k] === '(' && !--n) break; }
    let regs = m[1] === 'fastcall' ? 2 : 0, sum = 0; for (const t of split(m[2].slice(k + 1, -1))) { if (t === '...') return 0; const b = bytes(p, t); if (b === undefined) return undefined; if (regs && b === 4 && !/^float$/.test(t)) { regs--; continue; } sum += b; } return sum;
  }
  const f = p.types.func(name) ?? p.types.func(name.replace(/^_+/, '')); if (!f) return undefined;
  return f.variadic || f.cc !== '__stdcall' ? 0 : f.params.reduce((n, x) => n + up4(p.types.size(x.type)), 0);
}

/** What a program pushes for the calls to come, function by function. */
export class Pushes {
  readonly #levels: { bytes: number; sp: number; written: Set<number>; body: boolean }[] = []; #bytes = 0; #written = new Set<number>(); #body = false;
  /** Registers a function gives back as it found them: pushed before they are written, they are saved, not passed. */
  readonly #kept: { name: string; off: number }[]; readonly #space: number; readonly #writes = new WeakMap<Lifted, number[]>();
  constructor(s: Sleigh) { this.#kept = ['EBX', 'ESI', 'EDI', 'EBP'].flatMap((name) => { const r = s.registers.get(name); return r ? [{ name, off: r.off }] : []; }); this.#space = s.registerSpace; }
  /** An instruction was executed; sp: stack pointer after it. */
  see(l: Lifted, call: boolean, ret: boolean, sp: number) {
    if (call) { if (this.#levels.length > 50_000) this.#levels.splice(0, 25_000); this.#levels.push({ bytes: this.#bytes, sp: sp + 4, written: this.#written, body: this.#body }); this.#bytes = 0; this.#written = new Set(); this.#body = false; return; }
    if (ret) { this.back(sp); return; }
    const m = l.mnemonic.trim().toUpperCase(), b = l.body.trim().toUpperCase();
    if (m === 'PUSH') { const r = this.#kept.find((x) => x.name === b); if (!r || this.#written.has(r.off)) this.#bytes += 4; return; }
    const n = /^ESP\s*,\s*(?:0X([0-9A-F]+)|(\d+))$/.exec(b), v = n ? (n[1] ? parseInt(n[1], 16) : Number(n[2])) : 0;
    if (m === 'POP') this.#bytes = Math.max(0, this.#bytes - 4); else if (m === 'ADD' && n) this.#bytes = Math.max(0, this.#bytes - v); else if (m === 'SUB' && n) this.#bytes = this.#body ? this.#bytes + v : 0;
    else if (m === 'LEAVE' || /^(?:MOV|AND|LEA)$/.test(m) && /^ESP\s*,/.test(b)) this.#bytes = 0; else if (!(m === 'MOV' && /^(?:EBP\s*,\s*ESP|EAX\s*,\s*(?:0X[0-9A-F]+|\d+))$/.test(b))) this.#body = true;
    let w = this.#writes.get(l); if (!w) this.#writes.set(l, w = this.#kept.filter((r) => l.ops.some((o) => o.out?.space === this.#space && Number(o.out.off) >= r.off && Number(o.out.off) < r.off + 4)).map((r) => r.off)); for (const r of w) this.#written.add(r);
  }
  /** Bytes pushed for the call in progress. */
  get pushed(): number { return this.#levels.at(-1)?.bytes ?? 0; }
  /** The call in progress came back; sp: stack pointer after it. */
  back(sp: number) { const l = this.#levels.pop(); if (!l) return; this.#bytes = Math.max(0, l.bytes - Math.max(0, sp - l.sp)); this.#written = l.written; this.#body = true; }
}
