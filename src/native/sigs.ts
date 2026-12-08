// Byte patterns with wildcards: the bytes that depend on the load address or on the layout of the program
// (call targets, absolute addresses, RIP-relative displacements) become wildcards. Used for signatures
// (finding a function from one version to another) and for generated YARA rules.
import { createRequire } from 'node:module';
import type { Program } from './program.ts';
import type { Analysis } from './analyze.ts';
import { disassemble } from './disasm.ts';

export type MaskMode = 'strict' | 'normal' | 'loose';
/** Pattern: bytes, mask (0xff = fixed, 0 = wildcard), instruction starts (offsets in the pattern) and text. */
export interface Masked { bytes: Uint8Array; mask: Uint8Array; starts: number[]; text: string[] }

let iced: any;
const loadIced = () => (iced ??= createRequire(import.meta.url)('iced-x86'));

/** Value that looks like an address of the image (beyond 64 KiB so as not to mask small constants). */
function addressLike(p: Program, v: bigint): boolean {
  if (v < 0x10000n) return false;
  const o = p.toOff(v);
  return o >= 0 && !!p.seg(o);
}
const le = (b: Uint8Array, o: number, n: number) => { let v = 0n; for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i] ?? 0); return v; };

/** Masked bytes of the instructions from `start`, up to maxBytes bytes (or `end`, or maxInsns instructions). */
export function maskedCode(p: Program, an: Analysis | null, start: number, o: { maxBytes: number; end?: number; mode?: MaskMode; maxInsns?: number }): Masked {
  const mode = o.mode ?? 'normal', end = o.end ?? Infinity, maxInsns = o.maxInsns ?? 10_000;
  const bytes: number[] = [], mask: number[] = [], starts: number[] = [], text: string[] = [];
  const cpu = p.arch.cpu;
  if (cpu === 'x86' || cpu === 'x64' || cpu === 'x16') {
    const raw = p.read(start, Math.max(16, Math.min(o.maxBytes + 16, end === Infinity ? o.maxBytes + 16 : end - start)));
    if (!raw?.length) return { bytes: new Uint8Array(0), mask: new Uint8Array(0), starts, text };
    const { Decoder, DecoderOptions, Formatter, FormatterSyntax, FlowControl, OpKind, Register, Code } = loadIced();
    const d = new Decoder(cpu === 'x64' ? 64 : cpu === 'x86' ? 32 : 16, raw, DecoderOptions.None), fm = new Formatter(FormatterSyntax.Intel);
    fm.hexPrefix = '0x'; fm.hexSuffix = ''; fm.uppercaseHex = false; fm.spaceAfterOperandSeparator = true; fm.firstOperandCharIndex = 8;
    d.ip = p.va(start);
    const near = new Set([OpKind.NearBranch16, OpKind.NearBranch32, OpKind.NearBranch64]), far = new Set([OpKind.FarBranch16, OpKind.FarBranch32]);
    try {
      while (d.canDecode && starts.length < maxInsns) {
        const pos = d.position;
        if (pos >= o.maxBytes || start + pos >= end) break;
        const ins = d.decode(), len = d.position - pos;
        if (ins.code === Code.INVALID || pos + len > raw.length) { ins.free(); break; }
        const co = d.getConstantOffsets(ins), m = new Array<number>(len).fill(0xff);
        const wild = (off: number, size: number) => { for (let k = 0; k < size; k++) m[off + k] = 0; };
        const branch = near.has(ins.op0Kind) && co.immediateSize > 0;
        if (branch) {
          // Displacement of a branch: it changes as soon as the surrounding code moves (strict keeps the short jumps).
          if (mode !== 'strict' || co.immediateSize >= 2) wild(co.immediateOffset, co.immediateSize);
        } else {
          for (const [off, size] of [[co.immediateOffset, co.immediateSize], [co.immediateOffset2, co.immediateSize2]] as [number, number][]) {
            if (!size) continue;
            if (mode === 'loose' || far.has(ins.op0Kind) || (size >= 4 && addressLike(p, le(raw, pos + off, size)))) wild(off, size);
          }
        }
        if (co.displacementSize) {
          const base = ins.memoryBase, idx = ins.memoryIndex;
          const rel = base === Register.RIP || base === Register.EIP, abs = base === Register.None && idx === Register.None;
          if (rel || abs || mode === 'loose' || (co.displacementSize >= 4 && addressLike(p, BigInt.asUintN(64, BigInt(ins.memoryDisplacement))))) wild(co.displacementOffset, co.displacementSize);
        }
        starts.push(bytes.length);
        for (let k = 0; k < len; k++) { bytes.push(raw[pos + k]); mask.push(m[k]); }
        text.push(fm.format(ins));
        const flow = ins.flowControl;
        co.free(); ins.free();
        if (o.end === undefined && (flow === FlowControl.Return || flow === FlowControl.UnconditionalBranch || flow === FlowControl.IndirectBranch) && bytes.length >= 16) break;
      }
    } finally { d.free(); fm.free(); }
  } else {
    // Other processors: the whole instruction becomes a wildcard if it designates an address (known cross-reference,
    // relative to the program counter, loading of a page); “loose” also masks any instruction with an immediate.
    const lines = disassemble(p, an, start, { count: maxInsns, end: Math.min(end, start + o.maxBytes) });
    const pcRel = /^(?:adrp?|auipc|lui|lis|addis|sethi|la|lla|ldr\w*\s+[^,]+,\s*(?:\[pc|=|0x)|ld\w*\s+.*\(pc\)|lea\w*\s+.*\(pc\))/i;
    const jumpy = /^(?:b|bl|blx|j|jal|call|jsr|bsr|bra|brl|bal|b\.\w+|b(?:eq|ne|lt|le|gt|ge|hi|ls|cc|cs|mi|pl|vs|vc)\w*|c?bn?z|tbn?z|beqz|bnez|bgez|bltz|blez|bgtz|bc\w*)\s+(?:[^\s,]+,\s*)*(?:0x[0-9a-f]+|[A-Za-z_.$][\w.$@]*)\s*$/i;
    for (const l of lines) {
      if (bytes.length + l.bytes.length > o.maxBytes) break;
      const refs = an ? an.xrefs.fromRange(l.addr, l.addr + l.bytes.length).length > 0 : false;
      const imm = /#-?(?:0x)?[0-9a-f]+|\$-?(?:0x)?[0-9a-f]+\b/i.test(l.text);
      const hide = refs || pcRel.test(l.text) || jumpy.test(l.text) || (mode === 'loose' && imm) || l.text.startsWith('.byte');
      starts.push(bytes.length);
      for (const x of l.bytes) { bytes.push(x); mask.push(hide ? 0 : 0xff); }
      text.push(l.text);
    }
  }
  return { bytes: Uint8Array.from(bytes), mask: Uint8Array.from(mask), starts, text };
}

/** Prefix of a pattern (first n instructions). */
export function prefix(m: Masked, insns: number): Masked {
  const n = insns >= m.starts.length ? m.bytes.length : m.starts[insns];
  return { bytes: m.bytes.subarray(0, n), mask: m.mask.subarray(0, n), starts: m.starts.slice(0, insns), text: m.text.slice(0, insns) };
}
export const fixedCount = (m: { mask: Uint8Array }) => { let n = 0; for (const x of m.mask) if (x) n++; return n; };

/** Positions of a masked pattern in `hay` (at most `max`), anchoring the search on the longest run of fixed bytes. */
export function findMasked(hay: Uint8Array, bytes: Uint8Array, mask: Uint8Array, max = 2, from = 0): number[] {
  const out: number[] = [], n = bytes.length;
  if (!n || hay.length < n) return out;
  let best = 0, bestLen = 0;
  for (let i = 0; i < n;) { if (!mask[i]) { i++; continue; } let j = i; while (j < n && mask[j]) j++; if (j - i > bestLen) { best = i; bestLen = j - i; } i = j; }
  const H = Buffer.from(hay.buffer, hay.byteOffset, hay.byteLength);
  const ok = (s: number) => { for (let k = 0; k < n; k++) if (mask[k] && hay[s + k] !== bytes[k]) return false; return true; };
  if (!bestLen) { for (let s = from; s + n <= hay.length && out.length < max; s++) out.push(s); return out; }
  const anchor = Buffer.from(bytes.subarray(best, best + bestLen));
  for (let c = H.indexOf(anchor, from + best); c >= 0 && out.length < max; c = H.indexOf(anchor, c + 1)) {
    const s = c - best;
    if (s >= from && s + n <= hay.length && ok(s)) out.push(s);
  }
  return out;
}

const hx = (x: number) => x.toString(16).toUpperCase().padStart(2, '0');
/** Removes leading and trailing wildcards (a pattern must start and end with a fixed byte). */
export function trimWild(m: { bytes: Uint8Array; mask: Uint8Array }): { bytes: Uint8Array; mask: Uint8Array; lead: number } {
  let a = 0, b = m.bytes.length;
  while (a < b && !m.mask[a]) a++;
  while (b > a && !m.mask[b - 1]) b--;
  return { bytes: m.bytes.subarray(a, b), mask: m.mask.subarray(a, b), lead: a };
}
/** Usual notations of a signature: IDA, x64dbg / Cheat Engine, C (bytes + mask), YARA. */
export function sigFormats(m: { bytes: Uint8Array; mask: Uint8Array }) {
  const cells = [...m.bytes].map((x, i) => (m.mask[i] ? hx(x) : null));
  return {
    ida: cells.map((c) => c ?? '?').join(' '),
    x64dbg: cells.map((c) => c ?? '??').join(' '),
    c_bytes: cells.map((c) => '\\x' + (c ?? '00')).join(''),
    c_mask: cells.map((c) => (c ? 'x' : '?')).join(''),
    yara: yaraHex(m),
  };
}
/** YARA hex string; long runs of wildcards become [n] jumps. */
export function yaraHex(m: { bytes: Uint8Array; mask: Uint8Array }): string {
  const parts: string[] = [];
  for (let i = 0; i < m.bytes.length;) {
    if (m.mask[i]) { parts.push(hx(m.bytes[i])); i++; continue; }
    let j = i; while (j < m.bytes.length && !m.mask[j]) j++;
    parts.push(j - i >= 4 ? `[${j - i}]` : Array(j - i).fill('??').join(' '));
    i = j;
  }
  return `{ ${parts.join(' ')} }`;
}
/** Reads a signature written in the style of IDA, x64dbg or YARA (“48 8B ?? ??”, “48 8B ? ?”, “{ 48 8B [4] }”). */
export function parseSig(s: string): { bytes: Uint8Array; mask: Uint8Array } {
  const t = s.trim().replace(/^\{|\}$/g, '').trim(), bytes: number[] = [], mask: number[] = [];
  for (const tok of t.split(/\s+/).filter(Boolean)) {
    const jump = /^\[(\d+)\]$/.exec(tok);
    if (jump) { for (let i = 0; i < Number(jump[1]); i++) { bytes.push(0); mask.push(0); } continue; }
    if (/^\?{1,2}$/.test(tok)) { bytes.push(0); mask.push(0); continue; }
    if (/^[0-9a-f]{2}$/i.test(tok)) { bytes.push(parseInt(tok, 16)); mask.push(0xff); continue; }
    if (/^(?:[0-9a-f]{2})+$/i.test(tok)) { for (let i = 0; i < tok.length; i += 2) { bytes.push(parseInt(tok.slice(i, i + 2), 16)); mask.push(0xff); } continue; }
    throw new Error(`unreadable signature element: “${tok}”`);
  }
  return { bytes: Uint8Array.from(bytes), mask: Uint8Array.from(mask) };
}
