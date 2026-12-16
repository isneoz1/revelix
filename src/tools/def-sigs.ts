// Hashes (cryptographic and fuzzy), unique byte signatures and generated-then-verified YARA rules.
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { basename, join, relative } from 'node:path';
import { t, InputError, NotNative } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import type { Func } from '../native/analyze.ts';
import type { Program } from '../native/program.ts';
import { TARGET } from './def-session.ts';
import { yaraScan } from './def-triage.ts';
import { walkDir, walkLimits } from '../util/files.ts';
import { ssdeep, ssdeepCompare, tlsh, tlshDiff, richHash, isSsdeep, isTlsh, SsdeepStream, TlshStream } from '../native/fuzzy.ts';
import { maskedCode, prefix, fixedCount, findMasked, trimWild, sigFormats, yaraHex, parseSig, type MaskMode, type Masked } from '../native/sigs.ts';
import { authentihash, peChecksum } from '../formats/pe.ts';
import { scanStrings, classify, type Str } from '../native/strings.ts';
import { apiDecl } from '../native/apidb.ts';
import { entropy, sizeText } from '../util/bin.ts';
import { render } from '../core/render.ts';
import { writeNew } from '../util/write.ts';
import { cutList, plural } from '../util/cut.ts';

const MODES = ['strict', 'normal', 'loose'] as const;
const MODE = t.oneOf(MODES, 'wildcards: strict (addresses and far calls), normal (+ all jumps), loose (+ all constants)', { def: 'normal' });
const hash = (alg: string, b: Uint8Array) => createHash(alg).update(b).digest('hex');
const MAX_FILE = 512 << 20;
function readSome(f: string): Buffer | null { try { const st = statSync(f); return st.size > MAX_FILE ? null : readFileSync(f); } catch { return null; } }

// ───────────── Hashes ─────────────
function digests(b: Uint8Array) {
  return { md5: hash('md5', b), sha1: hash('sha1', b), sha256: hash('sha256', b), sha512: hash('sha512', b), crc32: crc32(b).toString(16).padStart(8, '0'), ssdeep: ssdeep(b), tlsh: tlsh(b) };
}
const TLSH_NONE = 'none (TLSH needs at least 50 fairly varied bytes)';
function goBuildId(b: Buffer): string | undefined {
  const i = b.indexOf('Go build ID: "', 0, 'latin1');
  if (i < 0) return undefined;
  const j = b.indexOf(0x22, i + 14);
  return j > i && j - i < 300 ? b.toString('latin1', i + 14, j) : undefined;
}
function nativeIds(x: Target): Record<string, any> {
  const r: Record<string, any> = {};
  if (!x.isNative) return r;
  let p: Program;
  try { p = x.program; } catch { return r; }
  if (p.pe) {
    const d = p.file, lfanew = d.length > 0x40 ? new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(0x3c, true) : 0;
    const size = lfanew + 24 + 60 <= d.length ? new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(lfanew + 24 + 56, true) : 0;
    const declared = p.pe.checksum, computed = peChecksum(p.file);
    r.pe = {
      imphash: p.pe.imphash || 'no import',
      authentihash: authentihash(p.file, p.pe),
      rich_md5: richHash(p.file) ?? 'no Rich header',
      checksum: declared ? `0x${declared.toString(16)} (${declared === computed ? 'correct' : `wrong: 0x${computed.toString(16)} expected`})` : 'not filled in',
      symbol_server_key: `${p.pe.timestamp.toString(16).toUpperCase().padStart(8, '0')}${size.toString(16).toUpperCase()}`,
    };
    if (p.pe.pdb) r.pdb = { path: p.pe.pdb.path, key: p.pe.pdb.guid.replace(/-/g, '') + p.pe.pdb.age.toString(16).toUpperCase() };
  }
  if (p.elf?.buildId) r.build_id = p.elf.buildId;
  if (p.macho?.uuid) r.uuid = p.macho.uuid;
  const go = goBuildId(x.data);
  if (go) r.go_build_id = go;
  return r;
}
/** Fuzzy comparison of two sets of hashes; plain-language verdict. */
function likeness(a: { ssdeep: string; tlsh: string | null; sha256?: string }, b: { ssdeep: string; tlsh: string | null; sha256?: string }) {
  if (a.sha256 && a.sha256 === b.sha256) return { identical: true, verdict: 'identical contents' };
  const s = ssdeepCompare(a.ssdeep, b.ssdeep), d = a.tlsh && b.tlsh ? tlshDiff(a.tlsh, b.tlsh) : null;
  const near = (d !== null && d <= 50) || s >= 70, kin = (d !== null && d <= 100) || s >= 40;
  return { ssdeep_score: `${s} / 100`, tlsh_distance: d ?? 'not computable (TLSH missing)', verdict: near ? 'very close (same program, another version or variant)' : kin ? 'related (code or data in common)' : 'no notable resemblance' };
}

// ───────────── Unique signature ─────────────
/** Occurrences of a pattern in the loaded image (all segments). */
function countInImage(p: Program, m: { bytes: Uint8Array; mask: Uint8Array }, max = 2): { n: number; at: number[] } {
  const at: number[] = [];
  for (const s of p.segs) {
    if (!s.data.length || at.length >= max) continue;
    for (const o of findMasked(s.data, m.bytes, m.mask, max - at.length)) at.push(s.start + o);
  }
  return { n: at.length, at };
}
/** Shortest unique prefix of a sequence of instructions (at least 5 fixed bytes). */
function shortestUnique(p: Program, m: Masked): { k: number; sig: ReturnType<typeof trimWild> } | null {
  for (let k = 1; k <= m.starts.length; k++) {
    const sig = trimWild(prefix(m, k));
    if (fixedCount(sig) < 5) continue;
    if (countInImage(p, sig).n === 1) return { k, sig };
  }
  return null;
}
function locate(y: Target, sig: { bytes: Uint8Array; mask: Uint8Array }, limit: number) {
  if (!y.isNative) {
    const at = findMasked(y.data, sig.bytes, sig.mask, limit);
    return at.map((o) => ({ offset: '0x' + o.toString(16) }));
  }
  const p = y.program, an = y.analysis, at = countInImage(p, sig, limit).at;
  return at.map((a) => { const f = an.containing(a); return { address: p.fmt(a), function: f ? an.display(f) + (f.addr === a ? '' : ` + 0x${(a - f.addr).toString(16)}`) : '—' }; });
}

// ───────────── YARA rule ─────────────
// Strings common to many programs: runtime, libraries, metadata, headers.
const LIB = new RegExp([
  String.raw`This program (?:cannot|must) be run`, String.raw`Microsoft (?:Visual|Corporation|\(R\))`, String.raw`Visual C\+\+`, String.raw`MSVC[PR]\d*`, 'VCRUNTIME', 'api-ms-win', 'ucrtbase', 'mscoree', 'mscorlib', 'netstandard',
  String.raw`Runtime Error`, String.raw`\bR60\d\d\b`, 'bad allocation', 'bad array new length', 'string too long', 'invalid string position', 'vector too long', 'map/set too long', 'ios_base', 'Unknown exception', 'bad cast', 'bad typeid', '__non_rtti_object',
  'std::', '@std@@', '@boost@@', 'basic_string', 'allocator<', String.raw`GCC: \(`, 'GLIBC', 'GLIBCXX', 'CXXABI', 'libstdc\\+\\+', 'libgcc', 'ld-linux', '__libc_', '__cxa_', '__gmon_start__', '_ITM_', '_Jv_RegisterClasses', 'crtstuff', '/usr/lib/gcc', 'mingw', 'MinGW', 'cygwin',
  String.raw`^\.(?:text|data|rdata|bss|idata|edata|pdata|reloc|rsrc|tls|CRT|gfids|00cfg|gnu|note|eh_frame|init|fini|plt|got|dynsym|dynstr|symtab|strtab|comment|debug)`,
  String.raw`^(?:runtime|sync|internal|reflect|unicode|syscall|strconv|errors|math|sort|time|os|io|fmt|bufio|bytes|strings|context|net|crypto|encoding|vendor/golang\.org)[./]`, '/usr/local/go/', 'GOROOT', 'GOMAXPROCS', 'GODEBUG', 'goroutine ', String.raw`go1\.\d`,
  String.raw`/rustc/[0-9a-f]{40}/`, String.raw`\.cargo/registry`, String.raw`library/(?:core|std|alloc)/src`, 'called `Option::unwrap\\(\\)`', 'called `Result::unwrap\\(\\)`', 'panicked at', 'RUST_BACKTRACE',
  String.raw`^(?:System|Microsoft|Windows)\.[A-Z]`, '^<Module>', '^<PrivateImplementationDetails>', String.raw`^(?:get|set|add|remove|op)_[A-Z]`, String.raw`^\.c?ctor$`, String.raw`^java/(?:lang|util|io)/`, String.raw`^(?:kotlin|androidx?|javax?)[./]`,
  'OpenSSL', 'openssl', String.raw`crypto/[a-z0-9_]+\.c`, 'Qt[0-9]?Core', '^QObject', 'Borland', 'Embarcadero', String.raw`^TObject`, 'Copyright \\(c\\) [0-9]{4} Microsoft',
].join('|'), 'i');
const BENIGN = /(?:^|[./@])(?:microsoft|windows|windowsupdate|msftncsi|msn|live|office|bing|w3|xmlsoap|apple|digicert|verisign|globalsign|sectigo|comodo(?:ca)?|symantec|symcb|symcd|thawte|entrust|usertrust|letsencrypt|identrust|godaddy|starfieldtech|openssl|gnu|python|mozilla|unicode|ietf|iana|purl|openxmlformats|adobe|oracle|java)\.(?:com|org|net|io)\b/i;
const KEEP = new Set(['url', 'ip', 'email', 'domain', 'registry', 'path', 'command', 'user-agent', 'key', 'guid', 'sql']);
interface Cand { id: string; kind: 'text' | 'code'; yara: string; score: number; why: string; text?: string; at?: string; funcs?: Set<number>; func?: Func; fixed?: number }

function escYara(s: string): string {
  let o = '';
  for (const ch of Buffer.from(s, 'utf8')) {
    if (ch === 0x22) o += '\\"'; else if (ch === 0x5c) o += '\\\\'; else if (ch === 0x0a) o += '\\n'; else if (ch === 0x0d) o += '\\r'; else if (ch === 0x09) o += '\\t';
    else if (ch < 0x20 || ch >= 0x7f) o += '\\x' + ch.toString(16).padStart(2, '0'); else o += String.fromCharCode(ch);
  }
  return o;
}
/** YARA writing of a string according to its original encoding. */
function yaraString(s: Str, text: string): string {
  const ascii = /^[\x20-\x7e\t\r\n]*$/.test(text);
  if (s.enc === 'ascii' || s.enc === 'utf8') return `"${escYara(text)}" ascii`;
  if (s.enc === 'utf16le' && ascii) return `"${escYara(text)}" wide`;
  const enc = s.enc === 'utf16le' ? Buffer.from(text, 'utf16le') : s.enc === 'utf16be' ? Buffer.from(text, 'utf16le').swap16() : Buffer.from(text, 'utf8');
  return yaraHex({ bytes: enc, mask: new Uint8Array(enc.length).fill(0xff) });
}
function scoreString(text: string, imports: Set<string>): { score: number; why: string } | null {
  if (text.length < 6 || text.length > 4096) return null;
  if (imports.has(text) || apiDecl(text) || apiDecl(text.replace(/[AW]$/, ''))) return null;
  if (/^[\w.-]+\.(?:dll|exe|sys|drv|ocx|so(?:\.\d+)*|dylib)$/i.test(text) && apiDecl(text) === undefined && /^(?:kernel|user|gdi|advapi|shell|ole|oleaut|comctl|comdlg|ws2_|wininet|winhttp|crypt|bcrypt|ntdll|msvc|vcruntime|ucrt|lib[a-z]+\.so|libc|libm|libdl|libpthread|libSystem)/i.test(text)) return null;
  if (LIB.test(text)) return null;
  const distinct = new Set(text).size, letters = (text.match(/[A-Za-z]/g) ?? []).length;
  if (distinct < 5 || letters < 3 || distinct < Math.min(12, text.length / 6)) return null;
  const cls = classify(text).filter((k) => KEEP.has(k));
  if (cls.some((k) => k === 'url' || k === 'domain' || k === 'email') && BENIGN.test(text)) return null;
  let score = Math.min(text.length, 40);
  const why: string[] = [];
  if (/\.pdb$/i.test(text)) { score += 45; why.push('PDB path'); }
  if (/^(?:Global|Local)\\./.test(text)) { score += 30; why.push('named object (mutex…)'); }
  for (const k of cls) { score += k === 'url' || k === 'ip' || k === 'email' ? 40 : k === 'domain' || k === 'registry' || k === 'key' ? 30 : k === 'path' || k === 'command' || k === 'user-agent' ? 25 : 12; why.push(k); }
  if (/%[-+ #0]*\d*(?:\.\d+)?[hlLzjt]*[sdiuxXfp]/.test(text) && letters < 10) score -= 15;
  // CamelCase identifier (dynamically loaded function, class, method): common from one program to another.
  const ident = /^[A-Za-z_][A-Za-z0-9_]*$/.test(text) && /[a-z][A-Z]/.test(text);
  if (ident) { score -= /^(?:Rtl|Nt|Zw|Ldr|Etw|Wnf|Tp|Csr|Dbg|Sym|Wer|Crypt|BCrypt|NCrypt|Wlan|Wsa|WSA|Wtf|Sh|Path|Url|Co|Ole|Var|Sys|Reg|Wnd|Get|Set|Create|Open|Close|Query|Is|Enum|Find|Load|Free|Register|Unregister)[A-Z]/.test(text) ? 30 : 12; why.push('identifier'); }
  else if (/^[0-9A-Fa-f]{16,}$/.test(text) || (/^[A-Za-z0-9+/]{20,}={0,2}$/.test(text) && /\d/.test(text) && /[A-Z]/.test(text) && /[a-z]/.test(text))) { score += 8; why.push('encoded value'); }
  // Registry keys that thousands of programs open: barely discriminating.
  if (/^(?:HKEY_\w+\\|HK[LC][MUR]\\)?(?:Software|System)\\(?:(?:Wow6432Node\\)?Microsoft\\Windows(?: NT)?\\CurrentVersion|Classes|Policies\\Microsoft|CurrentControlSet\\(?:Control|Services))(?:\\[^\\]{0,24})?$/i.test(text)) score -= 35;
  if (letters / text.length < 0.4) score -= 10;
  return { score, why: why.join(', ') || 'rare string' };
}
/** Prologue / epilogue instructions: identical in a multitude of functions, they characterize nothing. */
const PROLOGUE = /^(?:push|pop|endbr\d*|nop|int3|mov\s+(?:qword ptr |dword ptr )?\[[re]?sp[+-][^\]]*\],\s*\w+|mov\s+[re]?bp,\s*[re]?sp|sub\s+[re]?sp,|add\s+[re]?sp,|lea\s+[re]?bp,\s*\[[re]?sp|and\s+[re]?sp,|stp\s|ldp\s|str\s+x(?:29|30)|sub\s+sp,|add\s+sp,|mov\s+x29,|addiu\s+\$sp|sd\s+\$?ra|sw\s+\$?ra|paciasp|bti\b)/i;
/** Characteristic code window: after the prologue, at least `need` fixed bytes, preferably unique in the file. */
function codeWindow(m: Masked, data: Uint8Array, need = 16, maxLen = 48): { sig: ReturnType<typeof trimWild>; unique: boolean; at: number } | null {
  let first = 0;
  while (first < m.starts.length - 1 && PROLOGUE.test(m.text[first])) first++;
  let fallback: { sig: ReturnType<typeof trimWild>; unique: boolean; at: number } | null = null;
  for (let i = first; i < m.starts.length; i++) {
    const from = m.starts[i];
    for (let k = i + 1; k <= m.starts.length; k++) {
      const to = k < m.starts.length ? m.starts[k] : m.bytes.length;
      if (to - from > maxLen) break;
      const sig = trimWild({ bytes: m.bytes.subarray(from, to), mask: m.mask.subarray(from, to) });
      if (fixedCount(sig) < need) continue;
      const n = findMasked(data, sig.bytes, sig.mask, 2).length;
      if (n === 1) return { sig, unique: true, at: from + sig.lead };
      if (n > 1 && !fallback) fallback = { sig, unique: false, at: from + sig.lead };
      break;
    }
  }
  return fallback;
}
/** Valid rule name (letter or _ first, alphanumeric after). */
const ruleName = (s: string) => { const n = s.replace(/[^A-Za-z0-9_]/g, '_').replace(/_+/g, '_').slice(0, 100); return /^[A-Za-z_]/.test(n) ? n : `r_${n}`; };
function sizeBound(n: number): string { const v = Math.max(1, n * 2); return v < 1 << 20 ? `${Math.ceil(v / 1024)}KB` : `${Math.ceil(v / (1 << 20))}MB`; }
function header(x: Target): string | null {
  const b = x.data;
  if (b.length < 4) return null;
  if (b[0] === 0x4d && b[1] === 0x5a) return 'uint16(0) == 0x5A4D';
  const u = b.readUInt32LE(0), magic = [0x464c457f, 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xbebafeca, 0x0a786564, 0x6d736100, 0x04034b50, 0x46445025, 0x21726152, 0xafbc7a37, 0x0dd0feed];
  return magic.includes(u) ? `uint32(0) == 0x${u.toString(16).toUpperCase().padStart(8, '0')}` : null;
}
/** Library-looking function names: their code is shared by many programs. */
const LIBFN = /^(?:_?_?(?:security|chkstk|alloca|guard|scrt|crt|tmainCRT|wmainCRT|mainCRT|WinMainCRT|DllMainCRT|onexit|atexit|initterm|invoke_watson|report_|except_handler|CxxThrow|CxxFrame|libc|gmon|do_global|register_tm|deregister_tm|frame_dummy|start)|_start$|std::|boost::|core::|alloc::|runtime\.|sync\.|operator |__acrt|__vcrt|__std|__isa|__scrt)/;

function probe(cands: Cand[]): string {
  return `rule probe {\n  strings:\n${cands.map((q) => `    $${q.id} = ${q.yara}`).join('\n')}\n  condition:\n    any of them\n}\n`;
}
/** Identifiers of the patterns found by YARA-X in some content; patterns refused by the compiler are removed. */
function matched(cands: Cand[], data: Uint8Array): { hit: Set<string>; bad: Set<string> } {
  const bad = new Set<string>();
  let list = cands;
  for (let round = 0; round < 3; round++) {
    try {
      const r = yaraScan([{ name: 'probe', text: probe(list) }], data, 60_000), hit = new Set<string>();
      for (const h of r.hits) for (const m of h.patterns ?? []) hit.add(String(m.pattern).replace(/^\$/, ''));
      return { hit, bad };
    } catch {
      // Pattern refused (too slow, malformed): each one is tested to set the faulty ones aside.
      for (const q of list) { try { yaraScan([{ name: 'probe', text: probe([q]) }], new Uint8Array(0), 1000); } catch { bad.add(q.id); } }
      list = list.filter((q) => !bad.has(q.id));
      if (!list.length) return { hit: new Set(), bad };
    }
  }
  return { hit: new Set(), bad };
}

export const sigTools: Tool[] = [
  {
    name: 'hashes', group: 'triage', title: 'Hashes',
    desc: 'All the hashes of a file: MD5, SHA-1, SHA-256, SHA-512, CRC32, ssdeep and TLSH (fuzzy hashes), imphash, authentihash and Rich header (PE), build identifiers (PDB, build-id, UUID, Go). with= compares with another target or with an ssdeep/TLSH hash; path= groups the similar files of a folder.',
    input: { target: TARGET, with: t.str('other target, or ssdeep / TLSH hash, to compare'), path: t.str('folder: hashes of each file and groups of similar files'), sections: t.bool('hashes of each section', { def: false }), threshold: t.int('maximum TLSH distance to group (folder)', { def: 70, min: 0, max: 400 }), max: t.int('maximum number of files (folder)', { def: 500, min: 1, max: 20000 }) },
    run: (a, c) => {
      if (a.path) return folder(a, c);
      const x = c.target(), d = digests(x.data), data: any = { file: x.name, size: `${sizeText(x.data.length)}`, ...d, tlsh: d.tlsh ?? TLSH_NONE, ...nativeIds(x) };
      if (a.sections && x.isNative) data.sections = x.program.segs.filter((s) => s.data.length && s.name !== 'HEADER').map((s) => ({ name: s.name, size: s.data.length, md5: hash('md5', s.data), entropy: Math.round(entropy(s.data) * 100) / 100, ssdeep: ssdeep(s.data) }));
      if (a.with) {
        const w = String(a.with).trim();
        if (isSsdeep(w)) data.comparison = { with: w, ssdeep_score: `${ssdeepCompare(d.ssdeep, w)} / 100` };
        else if (isTlsh(w)) data.comparison = { with: w, tlsh_distance: d.tlsh ? tlshDiff(d.tlsh, w) : 'TLSH missing for the target' };
        else { const y = c.session.get(w), e = digests(y.data); data.comparison = { with: y.name, ...likeness(d, e) }; }
      }
      return { data, next: ['yara_gen', 'similar', 'diff'] };
    },
  },
  {
    name: 'signature', group: 'native', title: 'Byte signature',
    desc: 'Shortest byte signature that designates a function or an address uniquely, with address-dependent bytes replaced by wildcards: IDA, x64dbg / Cheat Engine, C (bytes + mask) and YARA notations. in= looks for it in another version; find= looks for an existing signature.',
    input: { target: TARGET, at: t.str('function or address'), find: t.str('signature to look for (IDA “48 8B ? ?”, x64dbg “48 8B ?? ??” or YARA “{ 48 8B [2] }”)'), in: t.str('other target where to look for the signature'), mode: MODE, max: t.int('maximum length (bytes)', { def: 96, min: 8, max: 1024 }), limit: t.int('results of a search', { def: 20, min: 1, max: 1000 }) },
    run: (a, c) => {
      const x = c.target();
      if (a.find) {
        let sig;
        try { sig = parseSig(a.find); } catch (e: any) { throw new InputError(`Unreadable signature: ${e.message}.`); }
        if (fixedCount(sig) < 2) throw new InputError('Signature too vague: at least two fixed bytes.');
        const y = a.in ? c.session.get(a.in) : x, hits = locate(y, sig, a.limit);
        return { data: { target: y.name, bytes: sig.bytes.length, results: hits.length ? hits : 'no occurrence' }, limits: hits.length >= a.limit ? [`at least ${plural(a.limit, 'occurrence')} (limit)`] : [], next: ['decompile', 'xrefs'] };
      }
      if (!a.at) throw new InputError('Give “at” (function or address to sign) or “find” (signature to look for).');
      if (!x.isNative) throw new NotNative('signature applies to native code (PE, ELF, Mach-O, raw binary).');
      const p = x.program, an = x.analysis, at = x.addr(a.at), f = an.funcs.get(at) ?? an.containing(at);
      const m = maskedCode(p, an, at, { maxBytes: a.max, end: f && f.addr === at && f.end > at ? f.end : undefined, mode: a.mode as MaskMode });
      if (!m.bytes.length) throw new InputError(`No readable byte at ${p.fmt(at)}.`);
      const where = f ? an.display(f) + (f.addr === at ? '' : ` + 0x${(at - f.addr).toString(16)}`) : p.fmt(at);
      const out: any = { address: p.fmt(at), location: where };
      let found = shortestUnique(p, m), via: any = null;
      if (!found && (p.arch.cpu === 'x86' || p.arch.cpu === 'x64') && f && f.addr === at) {
        // No unique signature in the function: sign a direct call (E8 rel32) and follow its target.
        for (const s of an.callers(at).slice(0, 40)) {
          const b = p.read(s.from, 1);
          if (!b || b[0] !== 0xe8) continue;
          const mc = maskedCode(p, an, s.from, { maxBytes: a.max, mode: a.mode as MaskMode }), u = shortestUnique(p, mc);
          if (u && u.sig.lead === 0) { found = u; via = { call: p.fmt(s.from), from: an.containing(s.from) ? an.display(an.containing(s.from)!) : '—', resolution: 'function address = position found + 5 + signed integer (32 bits) read at position + 1' }; break; }
        }
      }
      if (!found) {
        const all = trimWild(m), n = countInImage(p, all, 1000).n;
        Object.assign(out, { unique: false, occurrences: n, ...sigFormats(all), note: `no unique signature within ${plural(a.max, 'byte')}: increase max, or choose mode=strict` });
        return { data: out, next: ['disassemble'] };
      }
      const sig = found.sig;
      Object.assign(out, { unique: true, bytes: sig.bytes.length, wildcards: sig.bytes.length - fixedCount(sig), instructions: found.k, ...(sig.lead ? { offset: `the signature starts ${plural(sig.lead, 'byte')} after the address` } : {}), ...(via ? { via_call: via } : {}), ...sigFormats(sig) });
      if (!via) out.code = prefix(m, found.k).text.map((s) => s.replace(/\s+/g, ' ').trim()).join(' ; ');
      if (a.in) { const y = c.session.get(a.in); out.found_in = { target: y.name, results: locate(y, sig, a.limit) }; if (!out.found_in.results.length) out.found_in.results = 'missing: try mode=loose (changed constants) or diff_function'; }
      return { data: out, next: ['yara_gen', 'diff_function'] };
    },
  },
  {
    name: 'yara_gen', group: 'triage', title: 'Generate a YARA rule',
    desc: 'Writes a YARA rule for the target: the most characteristic strings (no API names nor strings of common libraries), wildcard code patterns of the functions that use them, file header and size. The rule is compiled by YARA-X and checked against the target; exclude=folder of clean files sets aside what also appears there and checks it for false positives.',
    input: { target: TARGET, name: t.str('rule name'), strings: t.int('maximum number of strings', { def: 10, min: 0, max: 60 }), code: t.int('maximum number of code patterns', { def: 3, min: 0, max: 20 }), funcs: t.str('functions to sign, separated by commas (otherwise: chosen from the strings)'), exclude: t.str('folder of clean files (false positives to avoid)'), condition: t.oneOf(['auto', 'all', 'any'] as const, 'condition: auto (half of the strings or the code patterns), all, any', { def: 'auto' }), imphash: t.bool('add “or pe.imphash() == …” (PE)', { def: false }), mode: MODE, max: t.int('maximum number of clean files', { def: 1000, min: 1, max: 100000 }), out: t.str('.yar file to write') },
    slow: true,
    run: (a, c) => yaraGen(a, c),
    writes: true,
  },
];

/** Hashes of a file read in 4 MiB blocks: any size, constant memory; null if the file is unreadable. */
function streamDigests(f: string): { size: number; sha256: string; ssdeep: string; tlsh: string | null } | null {
  let fd: number;
  try { fd = openSync(f, 'r'); } catch { return null; }
  try {
    const size = statSync(f).size, sha = createHash('sha256'), sd = new SsdeepStream(size), tl = new TlshStream(), buf = Buffer.allocUnsafe(4 << 20);
    for (let n = readSync(fd, buf, 0, buf.length, null); n > 0; n = readSync(fd, buf, 0, buf.length, null)) { const part = buf.subarray(0, n); sha.update(part); sd.update(part); tl.update(part); }
    return { size: size, sha256: sha.digest('hex'), ssdeep: sd.digest(), tlsh: tl.digest() };
  } catch { return null; } finally { closeSync(fd); }
}
function folder(a: any, c: Ctx) {
  const root = c.session.path(a.path);
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Folder not found: ${root}`);
  const w = walkDir(root, a.max), list = w.files, rows: any[] = [], skipped: string[] = [];
  for (let i = 0; i < list.length; i++) {
    if (c.signal.aborted) break;
    c.progress(i, list.length, relative(root, list[i]));
    const r = streamDigests(list[i]);
    if (!r) { skipped.push(relative(root, list[i])); continue; }
    rows.push({ file: relative(root, list[i]) || basename(list[i]), ...r });
  }
  // Groups: union of the close pairs (TLSH under the threshold, or ssdeep ≥ 60 if TLSH is missing).
  const up = rows.map((_, i) => i), find = (i: number): number => (up[i] === i ? i : (up[i] = find(up[i])));
  const pairs: { a: number; b: number; d: number | null; s: number }[] = [];
  for (let i = 0; i < rows.length; i++) for (let j = i + 1; j < rows.length; j++) {
    const A = rows[i], B = rows[j];
    if (A.sha256 === B.sha256) { pairs.push({ a: i, b: j, d: 0, s: 100 }); up[find(i)] = find(j); continue; }
    const d = A.tlsh && B.tlsh ? tlshDiff(A.tlsh, B.tlsh) : null;
    const s = d === null || d <= a.threshold ? ssdeepCompare(A.ssdeep, B.ssdeep) : 0;
    if ((d !== null && d <= a.threshold) || (d === null && s >= 60)) { pairs.push({ a: i, b: j, d, s }); up[find(i)] = find(j); }
  }
  const groups = new Map<number, number[]>();
  for (let i = 0; i < rows.length; i++) { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r)!.push(i); }
  const g = [...groups.values()].filter((q) => q.length > 1).sort((m, n) => n.length - m.length).map((q) => q.map((i) => rows[i].file));
  pairs.sort((m, n) => (m.d ?? 999) - (n.d ?? 999) || n.s - m.s);
  return {
    data: {
      folder: root, files: rows.length, similar_groups: g.length ? g : 'no file similar to another',
      close_pairs: cutList(pairs.map((q) => ({ a: rows[q.a].file, b: rows[q.b].file, tlsh_distance: q.d ?? '—', ssdeep_score: q.s })), 100),
      hashes: rows.map((r) => ({ ...r, tlsh: r.tlsh ?? '—' })),
    },
    limits: [
      ...walkLimits(w, a.max),
      ...(skipped.length ? [`${plural(skipped.length, 'unreadable file')} (access rights): ${skipped.join(', ')}`] : []),
      ...(rows.length + skipped.length < list.length ? [`computation stopped before the end: ${plural(list.length - rows.length - skipped.length, 'file')} not processed`] : []),
      // Pairs can be quadratic in number: the closest are shown, and all count in the groups
      ...(pairs.length > 60 ? [`${pairs.length} close pairs: the 60 closest are shown, all are counted in similar_groups`] : []),
    ],
  };
}

function yaraGen(a: any, c: Ctx) {
  const x = c.target(), native = x.isNative, today = new Date().toISOString().slice(0, 10);
  const p = native ? x.program : null, an = native ? x.analysis : null;
  const imports = new Set<string>(p ? p.imports.map((i) => i.name) : []);
  // 1. Candidate strings, scored.
  c.progress(0, 4, 'strings');
  const list: Str[] = native ? x.strings.list : scanStrings(x.data, { min: 6, utf16: true });
  const seen = new Set<string>(), cands: Cand[] = [];
  for (const s of list) {
    let text = s.text.replace(/(?<!\0)\0+$/, '');
    if (text.length > 160) text = text.slice(0, 160);
    const key = `${s.enc}:${text}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const sc = scoreString(text, imports);
    if (!sc) continue;
    const funcs = new Set<number>();
    if (an) for (const r of an.xrefs.toRange(s.addr, s.addr + 1)) { const f = an.containing(r.from); if (f && !f.isImport) funcs.add(f.addr); }
    cands.push({ id: `s${cands.length}`, kind: 'text', yara: yaraString(s, text), score: sc.score + (funcs.size ? 10 : 0), why: sc.why + (funcs.size ? ', used by code' : ''), text, at: p ? p.fmt(s.addr) : '0x' + s.off.toString(16), funcs });
  }
  cands.sort((m, n) => n.score - m.score);
  // A string contained in another one already kept adds nothing.
  const strs: Cand[] = [];
  for (const q of cands) { if (strs.length >= Math.max(a.strings * 4, 40)) break; if (strs.some((r) => r.text!.includes(q.text!) || q.text!.includes(r.text!))) continue; strs.push(q); }
  // 2. Code patterns: requested functions, or those that use the best strings.
  c.progress(1, 4, 'code patterns');
  const codes: Cand[] = [];
  if (p && an && a.code > 0) {
    let fns: Func[];
    if (a.funcs) fns = String(a.funcs).split(',').map((q) => q.trim()).filter(Boolean).map((q) => x.func(q));
    else {
      const weight = new Map<number, number>();
      for (const q of strs.slice(0, a.strings * 2)) for (const f of q.funcs ?? []) weight.set(f, (weight.get(f) ?? 0) + q.score);
      fns = [...weight].sort((m, n) => n[1] - m[1]).map(([f]) => an.funcs.get(f)!).filter((f) => f && f.size >= 24 && !LIBFN.test(an.display(f)));
    }
    for (const f of fns) {
      if (codes.length >= a.code * 3) break;
      const m = maskedCode(p, an, f.addr, { maxBytes: 256, end: f.end > f.addr ? f.end : undefined, mode: a.mode as MaskMode });
      // Window after the prologue, of at least 16 fixed bytes, unique in the file if possible.
      const w = codeWindow(m, x.data);
      if (!w) continue;
      const off = w.at ? ` + 0x${w.at.toString(16)}` : '';
      codes.push({ id: `c${codes.length}`, kind: 'code', yara: yaraHex(w.sig), score: fixedCount(w.sig) + (w.unique ? 100 : 0), why: `code of ${an.display(f)}${off}`, at: p.fmt(f.addr + w.at), func: f, fixed: fixedCount(w.sig) });
    }
    codes.sort((m, n) => n.score - m.score);
  }
  // 3. Verification by YARA-X: present in the target, absent from the clean files.
  c.progress(2, 4, 'YARA-X verification');
  let pool = [...strs, ...codes];
  const inTarget = matched(pool, x.data);
  pool = pool.filter((q) => inTarget.hit.has(q.id) && !inTarget.bad.has(q.id));
  const gw = a.exclude ? walkDir(c.session.path(a.exclude), a.max) : null, good = gw ? gw.files : [];
  // The target itself may be in the folder of clean files: it is ignored.
  const isSelf = (b: Buffer) => b.length === x.data.length && hash('sha256', b) === x.sha256;
  // YARA-X scans in memory: a clean file over 512 MiB is not examined, and the result says so.
  const tooBig = new Set<string>();
  if (a.exclude && !good.length) throw new InputError(`No file in “${a.exclude}”.`);
  const dropped = new Map<string, string>();
  let filterStopped = false;
  for (let i = 0; i < good.length && pool.length; i++) {
    if (c.signal.aborted) { filterStopped = true; break; }
    c.progress(i, good.length, `clean files: ${basename(good[i])}`);
    const b = readSome(good[i]);
    if (!b) { tooBig.add(good[i]); continue; }
    if (isSelf(b)) continue;
    const r = matched(pool, b);
    for (const id of r.hit) dropped.set(id, relative(c.session.path(a.exclude), good[i]));
    pool = pool.filter((q) => !r.hit.has(q.id));
  }
  const S = pool.filter((q) => q.kind === 'text').slice(0, a.strings), C = pool.filter((q) => q.kind === 'code').slice(0, a.code);
  if (!S.length && !C.length) throw new InputError(`Nothing characteristic enough for a rule${dropped.size ? ` (${plural(dropped.size, 'candidate')} set aside because present in the clean files)` : ''}: give funcs=… or reduce exclude.`);
  // 4. Rule.
  S.forEach((q, i) => (q.id = `s${i + 1}`)); C.forEach((q, i) => (q.id = `c${i + 1}`));
  const head = header(x), parts: string[] = [];
  const sCond = S.length ? (a.condition === 'all' ? 'all of ($s*)' : a.condition === 'any' ? 'any of ($s*)' : S.length <= 3 ? 'all of ($s*)' : `${Math.ceil(S.length / 2)} of ($s*)`) : '';
  const cCond = C.length ? (a.condition === 'any' ? 'any of ($c*)' : 'all of ($c*)') : '';
  const body = a.condition === 'all' ? [sCond, cCond].filter(Boolean).join(' and ') : [sCond, cCond].filter(Boolean).join(' or ');
  const imp = a.imphash && p?.pe?.imphash ? p.pe.imphash : '';
  if (head) parts.push(head);
  parts.push(`filesize < ${sizeBound(x.data.length)}`);
  parts.push(imp ? `(${body} or pe.imphash() == "${imp}")` : `(${body})`);
  const name = ruleName(a.name || `Opsis_${x.name}`);
  const comment = (q: Cand) => `  // ${q.why}${q.at ? ` @ ${q.at}` : ''}`;
  const rule = [
    ...(imp ? ['import "pe"', ''] : []),
    `rule ${name}`,
    '{',
    '    meta:',
    `        description = "Generated by Opsis for ${escYara(x.name)}"`,
    '        author = "Opsis yara_gen"',
    `        date = "${today}"`,
    `        hash = "${x.sha256}"`,
    '',
    '    strings:',
    ...[...S, ...C].map((q) => `        $${q.id} = ${q.yara}${comment(q)}`),
    '',
    '    condition:',
    `        ${parts.join(' and\n        ')}`,
    '}',
    '',
  ].join('\n');
  c.progress(3, 4, 'checking the rule');
  const self = yaraScan([{ name: 'generated', text: rule }], x.data, 60_000);
  if (!self.hits.length) throw new InputError('The generated rule does not recognize the target (unexpected case): please report it with the file\'s hash.');
  const fp: string[] = [];
  for (const g of good) { const b = readSome(g); if (!b) tooBig.add(g); if (b && !isSelf(b) && yaraScan([{ name: 'generated', text: rule }], b, 60_000).hits.length) fp.push(relative(c.session.path(a.exclude), g)); }
  let written: string | undefined;
  if (a.out) {
    const o = c.session.path(a.out);
    if (existsSync(o)) throw new InputError(`“${o}” already exists: choose another name.`);
    c.session.need('write', 'writing the rule');
    writeNew(o, rule);
    written = o;
  }
  const check = { target: 'recognized (compiled and verified by YARA-X)', ...(good.length ? { clean_files: `${good.length - tooBig.size} analyzed${tooBig.size ? ` out of ${good.length}` : ''}, ${plural(fp.length, 'false positive')}${fp.length ? ': ' + fp.join(', ') : ''}`, rejected_candidates: dropped.size, ...(tooBig.size ? { not_examined: `${plural(tooBig.size, 'file')} over 512 MiB or unreadable: ${[...tooBig].map((g) => relative(c.session.path(a.exclude), g)).join(', ')}` } : {}) } : { clean_files: 'not verified (exclude=folder to set false positives aside)' }) };
  const detail = { strings: S.map((q) => ({ id: '$' + q.id, value: q.text, reason: q.why, at: q.at })), code_patterns: C.map((q) => ({ id: '$' + q.id, function: q.why.replace(/^code of /, ''), fixed_bytes: q.fixed, at: q.at })), verification: check, ...(written ? { file: written } : {}) };
  return {
    text: `${rule}\n${render(detail)}`,
    data: { rule: name, text: rule, ...detail },
    limits: [...(inTarget.bad.size ? [`${plural(inTarget.bad.size, 'pattern')} refused by YARA-X`] : []), ...(fp.length ? ['false positives remain: add files to exclude or increase strings'] : []), ...(gw ? walkLimits(gw, a.max, 'clean files') : []), ...(filterStopped ? ['candidate sorting interrupted: the rule was still verified on every clean file'] : [])],
    next: ['yara'],
  };
}
