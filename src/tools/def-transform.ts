// Data transformations (decoding, decryption, chained decompression) and indicators of compromise.
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, statSync } from 'node:fs';
import { gunzipSync, inflateRawSync, inflateSync } from 'node:zlib';
import { basename, join, relative } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET, identity } from './def-session.ts';
import { parseOps, runOps, OPS, ALIASES, TransformError, printable, detectLayer } from '../native/transforms.ts';
import { WALLETS } from '../native/wallets.ts';
import { IOC_TYPES as TYPES, extractIocs, leftOut, defang, toCsv, toStix, toMisp, toSuricata, type Ioc, type Source } from '../native/iocs.ts';
import { scanStrings } from '../native/strings.ts';
import { stringsIn, tableStrings } from '../formats/strtables.ts';
import { xorSearch, stackStrings } from '../native/hidden.ts';
import { identify } from '../formats/identify.ts';
import { entropy, hexdump, parseNum, sizeText } from '../util/bin.ts';
import { deobfuscate, type Lang } from '../native/deobf.ts';
import { Ole } from '../formats/docs.ts';
import { openArchive } from '../archive/archive.ts';
import { writeNew } from '../util/write.ts';
import { walkDir, walkLimits } from '../util/files.ts';
import { cutList, plural } from '../util/cut.ts';
import { contents, openCarrier, newLeft, leftNotes, type Left } from '../archive/contents.ts';
import { isBox, piecesOf, MEDIA } from './inside.ts';

/** Text of a script: UTF-16 (with or without BOM), UTF-8, otherwise latin1. */
function scriptText(b: Buffer): string {
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) return b.subarray(2).toString('utf16le');
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) return Buffer.from(b.subarray(2)).swap16().toString('utf16le');
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return b.subarray(3).toString('utf8');
  if (b.length >= 4 && b[1] === 0 && b[3] === 0 && b[0] !== 0) return b.toString('utf16le');
  const u = b.toString('utf8');
  return u.includes('\ufffd') ? b.toString('latin1') : u;
}
/** VBA macros of an Office document (OLE2 or OOXML), or null. */
function macros(x: Target): string | null {
  const list: Ole[] = [];
  try {
    if (x.data[0] === 0x50 && x.data[1] === 0x4b) { const ar = openArchive(x.data, 'zip', x.name); for (const e of ar?.entries ?? []) if (/vbaProject\.bin$/i.test(e.path)) list.push(new Ole(e.read())); }
    else if (x.data.length > 8 && x.data.readUInt32BE(0) === 0xd0cf11e0) list.push(new Ole(x.data));
  } catch { return null; }
  const mac = list.flatMap((o) => { try { return o.vba(); } catch { return []; } });
  return mac.length ? mac.map((m) => `' ===== module ${m.module}\n${m.code}`).join('\n\n') : null;
}

const MAX_IN = 512 << 20;
/** Data to transform; `cut`: bytes left aside beyond 512 MiB (reported in the result). */
function source(a: any, c: Ctx): { buf: Buffer; from: string; x?: Target; cut?: number } {
  if (a.data !== undefined && a.data !== null) return { buf: Buffer.from(String(a.data), 'utf8'), from: 'given text' };
  const x = c.target();
  const at = a.at === undefined ? '' : String(a.at).trim();
  const fileRange = (o: number) => {
    if (!(o >= 0 && o <= x.data.length)) throw new InputError(`Offset outside the file: 0x${o.toString(16)} (size 0x${x.data.length.toString(16)}).`);
    const want = Math.min(a.size ?? x.data.length - o, x.data.length - o), n = Math.min(want, MAX_IN);
    return { buf: x.data.subarray(o, o + n), from: `${x.name} @ file 0x${o.toString(16)}`, x, cut: want - n };
  };
  if (!at) return fileRange(0);
  if (/^file:/i.test(at) || !x.isNative) { let o: number; try { o = parseNum(at.replace(/^file:/i, '')); } catch { throw new InputError(`Unreadable offset: ${at}`); } return fileRange(o); }
  const p = x.program, ad = x.addr(at), seg = p.seg(ad);
  if (!seg) throw new InputError(`Address outside the image: ${at}`);
  const want = a.size ?? seg.end - ad, n = Math.min(want, MAX_IN), r = p.read(ad, n);
  if (!r) throw new InputError(`Cannot read at ${p.fmt(ad)}.`);
  return { buf: Buffer.from(r), from: `${x.name} @ ${p.fmt(ad)}`, x, cut: want - n };
}
function view(b: Buffer, as: string, limit: number): any {
  const part = b.subarray(0, limit), more = b.length > limit ? `\n… (${b.length - limit} more bytes; limit=… to see more)` : '';
  let mode = as;
  if (mode === 'auto') { const s = b.subarray(0, 65536); mode = s.length && printable(s) > 0.92 && !s.toString('utf8').includes('\ufffd') ? 'text' : 'hex'; }
  if (mode === 'text') return part.toString('utf8') + more;
  if (mode === 'base64') return part.toString('base64') + more;
  if (mode === 'strings') { const l = scanStrings(b, { min: 4, utf16: true, max: 500 }); return l.length ? l.map((s) => ({ offset: '0x' + s.off.toString(16), encoding: s.enc, text: s.text.slice(0, 200) })) : 'no string'; }
  return hexdump(part) + more;
}

/** Texts to search: strings (any encoding); with `hidden`, strings masked by XOR, built on the stack, encoded in Base64. */
const WIN = 4096, STEP = 3840;
/** Cuts a long text into overlapping windows: nothing is lost, nothing is counted twice. */
function* windows(text: string, base: number, fmt: (n: number) => string, scale: number, where: string, revealed = false): Generator<Source> {
  const r = revealed ? { revealed: true } : {};
  if (text.length <= WIN) { yield { text, where, base, fmt, scale, ...r }; return; }
  for (let k = 0; k < text.length; k += STEP) {
    const last = k + WIN >= text.length;
    yield { text: text.slice(k, k + WIN), where, base: base + Math.round(k * scale), fmt, scale, ...(last ? {} : { until: STEP }), ...r };
    if (last) break;
  }
}
const SCALE: Record<string, number> = { utf16le: 2, utf16be: 2, utf32le: 4, utf32be: 4 };
const CHUNK = 64 << 20, OVERLAP = 64 << 10;
/** Strings of a file of any size, read in overlapping 64 MiB blocks (a string straddling two blocks is not lost). */
/** Strings of a file read in pieces; an unreadable file, or one whose reading stops, is reported through `fail`. */
function* fileStrings(path: string, rel: string, fail: (why: string) => void): Generator<Source> {
  let fd: number;
  try { fd = openSync(path, 'r'); } catch (e: any) { fail(`${rel} (${e.code ?? 'unreadable'})`); return; }
  try {
    const size = fstatSync(fd).size, buf = Buffer.allocUnsafe(Math.min(size, CHUNK + OVERLAP)), fmt = (n: number) => `${rel}:0x${n.toString(16)}`;
    for (let off = 0; off < size; off += CHUNK) {
      let n: number;
      try { n = readSync(fd, buf, 0, Math.min(CHUNK + OVERLAP, size - off), off); } catch (e: any) { fail(`${rel} (reading stopped at 0x${off.toString(16)}: ${e.code ?? 'error'})`); return; }
      const last = off + CHUNK >= size;
      for (const s of scanStrings(buf.subarray(0, n), { min: 6, utf16: true, max: 10_000_000 })) { if (!last && s.off >= CHUNK) continue; yield* windows(s.text, off + s.off, fmt, SCALE[s.enc] ?? 1, fmt(off + s.off)); }
    }
  } finally { closeSync(fd); }
}
/** Files held by a file of the folder, when it is a package, an archive or an installer. */
function* carried(path: string, rel: string, left: Left, hidden: boolean, notes: string[], signal: AbortSignal): Generator<Source> {
  let b: Buffer;
  try { if (statSync(path).size > 1 << 30) return; b = readFileSync(path); } catch { return; }
  const id = identify(b, basename(path));
  let opened;
  try { opened = openCarrier(b, id, basename(path)); } catch (e: any) { left.bad.push(`${rel} (${e.message})`); return; }
  if (opened) for (const p of contents(b, basename(path), left, { ident: id, opened, skip: MEDIA, signal })) yield* bufferSources(p.data, p.ident.type, `${rel}/${p.path}`, hidden, notes);
}
const SCRIPTS = /^(?:powershell|batch|vbs|vbe|js|jse|hta|wsf|shell|python|text)$/;
/** Readable text hidden in a Base64 block: UTF-8, UTF-16 (PowerShell -EncodedCommand) or compressed stream. */
function base64Text(s: string): { text: string; how: string } | null {
  const d = Buffer.from(s, 'base64');
  if (d.length < 8) return null;
  if (printable(d) > 0.9) return { text: d.toString('utf8'), how: 'Base64' };
  if (d.length % 2 === 0) { let z = 0; for (let i = 1; i < d.length; i += 2) if (!d[i]) z++; if (z > d.length * 0.4) { const t = d.toString('utf16le'); if (printable(Buffer.from(t, 'latin1')) > 0.9) return { text: t, how: 'Base64 UTF-16' }; } }
  for (const [f, how] of [[inflateRawSync, 'Base64 + Deflate'], [gunzipSync, 'Base64 + gzip'], [inflateSync, 'Base64 + zlib']] as const) { try { const u = f(d); if (u.length && printable(u) > 0.9) return { text: u.toString('utf8'), how }; } catch { /* another encoding */ } }
  return null;
}
/**
 * Texts to search: strings (any encoding); with `hidden`, strings masked by XOR, built on the stack, encoded in
 * Base64 (UTF-8, UTF-16, compressed), and, for a script, the deobfuscated script with each of its layers.
 */
function* sources(x: Target, hidden: boolean, notes: string[], left: Left, signal?: AbortSignal): Generator<Source> {
  const native = x.isNative;
  // Package, archive, installer: every file inside, at its own position
  if (native || isBox(x)) { for (const p of piecesOf(x, left, { skip: MEDIA, signal })) yield* bufferSources(p.data, p.ident.type, p.path, hidden, notes); if (!native) return; }
  const own = tableStrings(x.data, x.ident.type, 6), list = own ?? (native ? x.strings.list : scanStrings(x.data, { min: 6, utf16: true, utf32: true, max: 10_000_000 }));
  if (list.length >= 10_000_000) notes.push('10 million strings read at most: the end of the file was not scanned');
  const mapped = native && !own, fmt = mapped ? (n: number) => x.program.fmt(n) : (n: number) => '0x' + n.toString(16);
  for (const s of list) {
    const base = mapped ? s.addr : s.off;
    yield* windows(s.text, base, fmt, SCALE[s.enc] ?? 1, fmt(base));
    if (!hidden) continue;
    // Base64 blocks (including in the middle of a script line)
    for (const m of s.text.matchAll(/[A-Za-z0-9+/]{16,}={0,2}/g)) {
      if (m[0].length % 4) continue;
      const t = base64Text(m[0]);
      if (t) { const w = `${fmt(base)} (${t.how})`; yield* windows(t.text, base, () => w, 0, w); }
    }
  }
  if (hidden && !native && (SCRIPTS.test(x.ident.type) || /\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|wsf)$/i.test(x.name))) {
    try {
      const r = deobfuscate(scriptText(x.data.subarray(0, 8 << 20)));
      if (x.data.length > 8 << 20) notes.push('script deobfuscated on its first 8 MiB only');
      // Same bytes read again: a value already seen is not counted again (revealed), only the revealed values are added
      yield* windows(r.text, 0, () => 'deobfuscated script', 0, 'deobfuscated script', true);
      for (const [i, q] of r.layers.entries()) { const w = `layer ${i + 1} (${q.kind})`; yield* windows(q.text, 0, () => w, 0, w, true); }
    } catch { /* unreadable script: the strings are enough */ }
  }
  if (!hidden) return;
  const xs = xorSearch(x.data, { min: 6, max: 20000 });
  if (xs.length >= 20000) notes.push('20,000 XOR-masked texts examined at most (xor_search for the details)');
  if (x.data.length > 64 << 20) notes.push('XOR-masked texts searched in the first 64 MiB only');
  for (const h of xs) { const w = `0x${h.off.toString(16)} (${h.method} 0x${h.key.toString(16).padStart(2, '0')})`; yield* windows(h.text, h.off, () => w, 0, w); }
  if (native) {
    try {
      const p = x.program;
      if ((p.arch.cpu === 'x86' || p.arch.cpu === 'x64') && x.data.length < 64 << 20) for (const f of x.analysis.list) { if (f.isImport) continue; for (const s of stackStrings(p, f, 6)) yield { text: s.text, where: `${p.fmt(s.at)} (stack)` }; }
    } catch { /* analysis impossible: keep the rest */ }
  }
}
/** Texts of one content: its strings, its Base64 blocks and, for a script, its deobfuscated layers. */
function* bufferSources(b: Buffer, type: string, path: string, hidden: boolean, notes: string[]): Generator<Source> {
  const fmt = (n: number) => `${path}:0x${n.toString(16)}`;
  for (const s of stringsIn(b, type, { min: 6, utf16: true, max: 10_000_000 })) {
    yield* windows(s.text, s.off, fmt, SCALE[s.enc] ?? 1, fmt(s.off));
    if (hidden) for (const m of s.text.matchAll(/[A-Za-z0-9+/]{16,}={0,2}/g)) { if (m[0].length % 4) continue; const t = base64Text(m[0]); if (t) { const w = `${fmt(s.off)} (${t.how})`; yield* windows(t.text, s.off, () => w, 0, w); } }
  }
  if (!hidden) return;
  if (SCRIPTS.test(type) && b.length < 4 << 20) { try { const r = deobfuscate(scriptText(b)); if (r.layers.length) { const w = `${path} (deobfuscated)`; yield* windows(r.text, 0, () => w, 0, w, true); for (const q of r.layers) yield* windows(q.text, 0, () => w, 0, w, true); } } catch { /* unreadable script: the strings are enough */ } }
  if (/^(pe|elf|macho|dotnet)$/.test(type) && b.length < 64 << 20) { const xs = xorSearch(b, { min: 6, max: 5000 }); if (xs.length >= 5000) notes.push(`${path}: 5,000 XOR-masked texts examined at most`); for (const h of xs) { const w = `${fmt(h.off)} (${h.method} 0x${h.key.toString(16).padStart(2, '0')})`; yield* windows(h.text, h.off, () => w, 0, w); } }
}

export const transformTools: Tool[] = [
  {
    name: 'transform', group: 'data', title: 'Transform data', core: true,
    desc: 'Decodes, decrypts and decompresses in a chain, CyberChef style: Base64 (any alphabet), Base32, Base58, Ascii85, hexadecimal, URL, escapes, character codes, XOR, ROT, RC4, AES (ECB, CBC, CTR, CFB, OFB, GCM), DES, 3DES, ChaCha20, Salsa20, TEA, XTEA, hashes, zlib, gzip, LZMA, XZ, bzip2, LZ4, Zstandard, Brotli, Snappy, LZNT1, Xpress, LZO, LZFSE, LZVN, LZW. “auto” removes the recognized layers by itself. On a text (data=), the target or a range (at=, size=); open=true analyzes the result as a new target.',
    input: { target: TARGET, ops: t.req('operations separated by “|”, e.g. “base64 | xor 0x5a | zlib”; “auto” guesses the layers; “list” gives the list'), data: t.str('text to transform (instead of the target)'), at: t.str('start in the target: address, name or file:0x… (default: start of the file)'), size: t.int('bytes to read (default: up to the end of the segment or of the file; 512 MiB at most, the rest is reported)', { min: 1 }), as: t.oneOf(['auto', 'text', 'hex', 'base64', 'strings'] as const, 'result display', { def: 'auto' }), limit: t.int('bytes shown', { def: 4096, min: 16, max: 1 << 20 }), out: t.str('file where to write the result'), open: t.bool('open the result as a new target', { def: false }) },
    run: (a, c) => {
      if (/^\s*(?:list|help)\s*$/i.test(a.ops)) {
        const al = new Map<string, string[]>();
        for (const [k, v] of Object.entries(ALIASES)) al.set(v, [...(al.get(v) ?? []), k]);
        return { data: [{ operation: 'auto', role: 'recognizes and removes the successive layers (Base64, hexadecimal, URL, UTF-16, gzip, zlib, XZ, LZMA, bzip2, LZ4, Zstandard, LZFSE)', alias: '' }, ...Object.entries(OPS).map(([k, v]) => ({ operation: k, role: v.desc, alias: (al.get(k) ?? []).join(', ') }))], noEvidence: true };
      }
      const src = source(a, c);
      let res;
      try { res = runOps(src.buf, parseOps(a.ops)); } catch (e: any) { if (e instanceof TransformError) throw new InputError(`Transformation failed: ${e.message}.`); throw e; }
      const out = res.out, id = identify(out), known = !['data', 'text', 'unknown'].includes(id.type);
      const data: any = { source: `${src.from} (${plural(src.buf.length, 'byte')})`, steps: res.steps.length ? res.steps : 'none (operations without effect)', result: `${sizeText(out.length)}, entropy ${entropy(out).toFixed(2)}`, type: `${id.type} — ${id.desc}` };
      const layer = detectLayer(out);
      if (layer) data.remaining_layer = `${layer} recognized: add “| ${layer}” or “| auto”`;
      if (a.out) {
        const o = c.session.path(a.out);
        if (existsSync(o)) throw new InputError(`“${o}” already exists: choose another name.`);
        c.session.need('write', 'writing the result');
        writeNew(o, out);
        data.file = o;
      }
      if (a.open) {
        if (!out.length) throw new InputError('Empty result: nothing to open.');
        const n = c.session.add(`${src.x?.path ?? 'data'}!transform-${Date.now().toString(36)}`, Buffer.from(out), {}, true);
        data.new_target = identity(n);
        return { data, limits: src.cut ? [`input limited to 512 MiB: ${src.cut} following bytes not processed`] : [], next: ['inspect', 'strings', 'triage'] };
      }
      data.content = view(out, a.as, a.limit);
      return { data, limits: src.cut ? [`input limited to 512 MiB: ${src.cut} following bytes not processed (at= and size= for the rest)`] : [], next: known ? ['transform open=true (analyze the result)', 'transform out=… (write it)'] : layer ? [`transform ops=“… | ${layer}”`] : [] };
    },
  },
  {
    name: 'deobfuscate', group: 'triage', title: 'Deobfuscate a script',
    desc: 'Deobfuscates, without running anything, a PowerShell, VBScript/VBA (macros of an Office document included), batch or simple JavaScript script: concatenations, [char], -f, -join, -replace, reversals, Base64, compressed streams, -EncodedCommand, propagated constants, $env:ComSpec[4,15,25], Chr(), StrReverse(), carets and %VAR:~n,m%. Decoded payloads become layers, deobfuscated in turn; behaviors and indicators collected.',
    input: { target: TARGET, data: t.str('script to deobfuscate (instead of the target)'), lang: t.oneOf(['auto', 'powershell', 'vbscript', 'batch', 'javascript'] as const, 'language', { def: 'auto' }), layer: t.int('layer to show in full (0 = the script)', { min: 0, max: 100 }), limit: t.int('characters shown per layer', { def: 8000, min: 200, max: 4 << 20 }), out: t.str('file where to write the result (script and layers)') },
    run: (a, c) => {
      let src: string, name: string, hint = '', cutNote = '';
      if (a.data !== undefined && a.data !== null) { src = String(a.data); name = 'given text'; }
      else {
        const x = c.target();
        name = x.name; hint = `${x.ident.type} ${x.name}`;
        const vba = /^(?:ole|doc|xls|ppt|docx|xlsx|pptx|docm|xlsm|pptm)$/.test(x.ident.type) || /\.(?:doc|xls|ppt)[mx]?$/i.test(x.name) ? macros(x) : null;
        if (vba) { src = vba; hint = 'vba'; }
        else if (x.ident.category === 'document' && /^(?:ole|doc|xls|ppt)/.test(x.ident.type)) throw new InputError('Office document without VBA macro.');
        else { src = scriptText(x.data.subarray(0, 32 << 20)); if (x.data.length > 32 << 20) cutNote = `file over 32 MiB: only the first 32 MiB are read`; }
      }
      if (!src.trim()) throw new InputError('Empty script.');
      const lang = (a.lang === 'auto' ? undefined : a.lang) as Lang | undefined;
      const r = deobfuscate(src, lang ?? (hint ? (/vba|vbs|vbe|hta|wsf/i.test(hint) ? 'vbscript' : /powershell|ps1/i.test(hint) ? 'powershell' : /batch|\.bat|\.cmd/i.test(hint) ? 'batch' : /\.jse?\b|javascript/i.test(hint) ? 'javascript' : undefined) : undefined));
      const all = [{ text: r.text, where: 'script' }, ...r.layers.map((q, i) => ({ text: q.text, where: `layer ${i + 1}` }))];
      const found = extractIocs((function* () { for (const s of all) for (let k = 0; k < s.text.length; k += 3840) yield { text: s.text.slice(k, k + 4096), where: s.where }; })(), {});
      const cut = (s: string) => (s.length > a.limit ? `${s.slice(0, a.limit)}\n… (${s.length - a.limit} more characters: limit=… or layer=…)` : s);
      if (a.out) {
        const o = c.session.path(a.out);
        if (existsSync(o)) throw new InputError(`“${o}” already exists: choose another name.`);
        c.session.need('write', 'writing the deobfuscated script');
        writeNew(o, [r.text, ...r.layers.map((q, i) => `\n\n${'#'.repeat(8)} layer ${i + 1} (${q.kind}, ${q.lang}) ${'#'.repeat(8)}\n${q.text}`)].join(''));
      }
      if (a.layer !== undefined) { const q = a.layer === 0 ? { text: r.text } : r.layers[a.layer - 1]; if (!q) throw new InputError(`Layer ${a.layer} missing (${plural(r.layers.length, 'layer')}).`); return { text: cut(q.text), data: { layer: a.layer, text: q.text } }; }
      const data: any = {
        source: name, language: r.lang, passes: r.passes,
        behaviors: r.behaviors.length ? r.behaviors : 'no notable behavior recognized',
        layers: r.layers.length ? r.layers.map((q, i) => ({ n: i + 1, origin: q.kind, language: q.lang, depth: q.depth, size: q.text.length, preview: q.text.replace(/\s+/g, ' ').slice(0, 120) })) : 'no decoded payload',
        indicators: found.iocs.length ? cutList(found.iocs.map((q) => ({ type: q.type, value: q.value, where: q.where })), 100) : 'none',
        ...(a.out ? { file: c.session.path(a.out) } : {}),
        script: cut(r.text),
      };
      return { data, limits: [...(cutNote ? [cutNote] : []), ...r.notes, ...(found.iocs.length > 60 ? [`${plural(found.iocs.length, 'indicator')}, 60 shown (iocs for the full list)`] : [])], next: r.layers.length ? ['deobfuscate layer=1', 'iocs', 'transform'] : ['iocs'] };
    },
    writes: true,
  },
  {
    name: 'iocs', group: 'triage', title: 'Indicators of compromise', core: true,
    desc: `Indicators drawn from the target or a folder: URLs, domains, IPv4/IPv6, emails, registry keys, paths, mutexes, named pipes, HTTP user agents, wallets of ${WALLETS.length} cryptocurrencies recognized by their checksum (Bitcoin, Ethereum, Monero, Litecoin, Tron, XRP, Nano…), hashes, CVEs, including in strings masked by XOR, built on the stack or encoded in Base64. Benign infrastructure and private addresses set aside. CSV, JSON, STIX 2.1, MISP and Suricata rule exports.`,
    input: { target: TARGET, path: t.str('folder to scan (instead of the target)'), type: t.str(`types to keep, separated by commas (${TYPES.join(', ')}; wallet: every currency)`), format: t.oneOf(['table', 'csv', 'json', 'stix', 'misp', 'suricata'] as const, 'display or export', { def: 'table' }), defang: t.bool('defang the values (hxxp://, [.]) to share them without a live link', { def: false }), private: t.bool('keep private or reserved IP addresses', { def: false }), benign: t.bool('keep benign infrastructure (Microsoft, certificate authorities, W3C…)', { def: false }), hidden: t.bool('also search the masked strings (XOR, stack, Base64)', { def: true }), limit: t.int('values shown per type', { def: 200, min: 1, max: 100000 }), max: t.int('maximum number of files (folder)', { def: 2000, min: 1, max: 100000 }), out: t.str('export file (csv, json, stix or suricata)') },
    slow: true,
    run: (a, c) => {
      const keep = a.type ? new Set(String(a.type).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) : null;
      if (keep?.delete('wallet')) for (const k of WALLETS) keep.add(k);
      if (keep) for (const k of keep) if (!(TYPES as string[]).includes(k)) throw new InputError(`Unknown type “${k}”: ${TYPES.join(', ')}.`);
      let found: ReturnType<typeof extractIocs>, name: string, sha: string, file: any = undefined;
      const capNotes: string[] = [];
      if (a.path) {
        const root = c.session.path(a.path);
        if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Folder not found: ${root}`);
        const w = walkDir(root, a.max), list = w.files;
        let read = 0;
        const failed: string[] = [], left = newLeft();
        found = extractIocs((function* () { for (let i = 0; i < list.length; i++) { if (c.signal.aborted) return; c.progress(i, list.length, relative(root, list[i])); const rel = relative(root, list[i]) || basename(list[i]); yield* fileStrings(list[i], rel, (why) => failed.push(why)); yield* carried(list[i], rel, left, a.hidden, capNotes, c.signal); read++; } })(), { priv: a.private, benign: a.benign });
        capNotes.push(...leftNotes(left), ...walkLimits(w, a.max), ...(failed.length ? [`${plural(failed.length, 'file')} unreadable or partly read: ${failed.join(', ')}`] : []), ...(read < list.length ? [`analysis stopped before the end: ${plural(list.length - read, 'file')} out of ${list.length} not read`] : []));
        // Folder name only: a shared export does not show the machine's paths
        name = basename(root) || root; sha = '-';
      } else {
        const x = c.target();
        name = x.name; sha = x.sha256;
        file = { name: x.name, md5: x.hashes.md5, sha1: x.hashes.sha1, sha256: x.sha256, ...(x.isNative && x.program.pe?.imphash ? { imphash: x.program.pe.imphash } : {}) };
        const left = newLeft();
        found = extractIocs(sources(x, a.hidden, capNotes, left, c.signal), { priv: a.private, benign: a.benign });
        capNotes.push(...leftNotes(left));
      }
      let list = found.iocs.filter((q) => !keep || keep.has(q.type));
      list.sort((m, n) => TYPES.indexOf(m.type) - TYPES.indexOf(n.type) || n.count - m.count || m.value.localeCompare(n.value));
      const counts: Record<string, number> = {};
      for (const q of list) counts[q.type] = (counts[q.type] ?? 0) + 1;
      const notes = [...capNotes, ...(found.hidden.benign ? [`${plural(found.hidden.benign, 'benign infrastructure value')} set aside (benign=true to see them)`] : []), ...(found.hidden.reserved ? [`${plural(found.hidden.reserved, 'private or reserved address', 'private or reserved addresses')} set aside (private=true)`] : [])];
      if (a.format !== 'table') {
        const lost = leftOut(a.format, list); if (lost) notes.push(lost);
        const withFile: Ioc[] = file ? [...list, { type: 'hash', value: file.sha256, where: 'analyzed file', context: file.name, count: 1 }] : list;
        const text = a.format === 'csv' ? toCsv(list, a.defang) : a.format === 'stix' ? toStix(withFile, { name, sha256: sha }) : a.format === 'misp' ? toMisp(list, file ? { name, md5: file.md5, sha1: file.sha1, sha256: file.sha256, ...(file.imphash ? { imphash: file.imphash } : {}) } : { name }) : a.format === 'suricata' ? toSuricata(list) : JSON.stringify({ source: name, ...(file ? { file: file } : {}), indicators: list.map((q) => ({ type: q.type, value: a.defang ? defang(q.type, q.value) : q.value, occurrences: q.count, location: q.where, ...(q.note ? { note: q.note } : {}), context: q.context })) }, null, 2) + '\n';
        if (a.out) {
          const o = c.session.path(a.out);
          if (existsSync(o)) throw new InputError(`“${o}” already exists: choose another name.`);
          c.session.need('write', 'exporting the indicators');
          writeNew(o, text);
          return { data: { file: o, format: a.format, indicators: list.length, by_type: counts }, limits: notes, noEvidence: true };
        }
        return { text, data: { format: a.format, indicators: list.length }, limits: notes };
      }
      if (a.out) throw new InputError('out= needs an export format: format=csv, json, stix, misp or suricata.');
      const by: Record<string, any[]> = {};
      for (const q of list) { const l = (by[q.type] ??= []); if (l.length < a.limit) l.push({ value: a.defang ? defang(q.type, q.value) : q.value, occurrences: q.count, location: q.where, ...(q.note ? { note: q.note } : {}) }); }
      const over = Object.entries(counts).filter(([, n]) => n > a.limit).map(([k, n]) => `${k}: ${plural(n, 'value')}, ${a.limit} shown (limit)`);
      return { data: { ...(file ? { file: file } : { folder: name }), total: list.length, by_type: counts, ...(list.length ? by : { result: 'no indicator' }) }, limits: [...notes, ...over], next: ['iocs format=stix', 'iocs format=misp', 'iocs format=suricata', 'yara_gen'] };
    },
    writes: true,
  },
];
