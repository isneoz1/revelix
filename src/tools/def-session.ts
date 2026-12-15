// Session tools, evidence, open questions and knowledge.
import { t, InputError } from '../core/schema.ts';
import type { Registry, Tool } from '../core/registry.ts';
import { human, entropy, hexdump, parsePattern, findPattern, sizeText } from '../util/bin.ts';
import { tokens } from '../core/render.ts';
import { GROUPS } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { isCore } from '../formats/crash.ts';
import { isUpx } from '../archive/upx.ts';
import { strip, type CType } from '../native/ctypes.ts';
import { stringAt } from '../native/strings.ts';
import { VERSION } from '../core/version.ts';
import { denoAt } from '../formats/deno.ts';
import { packedOf } from '../archive/archive.ts';
import type { Packed } from '../formats/packed.ts';
import { writeNew } from '../util/write.ts';
import { plural } from '../util/cut.ts';
import { newLeft, leftNotes } from '../archive/contents.ts';
import { isBox, piecesOf } from './inside.ts';

/** Value of a C type read from memory: fields, elements, resolved pointers, named enumerations. */
function typedValue(x: Target, at: number, t0: CType, depth: number, budget: { n: number }): any {
  const p = x.program, db = p.types, t = strip(t0), le = p.arch.le;
  if (++budget.n > 4000) return '…';
  const bytes = (n: number) => p.read(at, n);
  const int = (n: number, signed: boolean): number | string => {
    const b = bytes(n);
    if (!b || b.length < n) return '(not mapped)';
    const dv = new DataView(b.buffer, b.byteOffset, n);
    if (n === 1) return signed ? dv.getInt8(0) : dv.getUint8(0);
    if (n === 2) return signed ? dv.getInt16(0, le) : dv.getUint16(0, le);
    if (n === 4) return signed ? dv.getInt32(0, le) : dv.getUint32(0, le);
    if (n === 8) { const v = signed ? dv.getBigInt64(0, le) : dv.getBigUint64(0, le); return v >= -(2n ** 53n) && v <= 2n ** 53n ? Number(v) : '0x' + BigInt.asUintN(64, v).toString(16); }
    return '0x' + Buffer.from(b).toString('hex');
  };
  switch (t.k) {
    case 'void': return null;
    case 'base': {
      if (t.meta === 'float') { const b = bytes(t.size); if (!b || b.length < t.size) return '(not mapped)'; const dv = new DataView(b.buffer, b.byteOffset, t.size); return t.size === 4 ? dv.getFloat32(0, le) : t.size === 8 ? dv.getFloat64(0, le) : '0x' + Buffer.from(b).toString('hex'); }
      if (t.meta === 'bool') return int(t.size, false) !== 0;
      const v = int(t.size, t.meta === 'int');
      if (t.char && typeof v === 'number' && v >= 0x20 && v < 0x7f) return `${v} '${String.fromCharCode(v)}'`;
      return typeof v === 'number' && t.meta !== 'int' && v > 9 ? `0x${v.toString(16)}` : v;
    }
    case 'enum': { const v = int(t.size, t.signed); if (typeof v !== 'number') return v; const hit = t.values.find(([, k]) => Number(k) === v); return hit ? `${hit[0]} (${v})` : v; }
    case 'ptr': {
      const v = p.ptr(at);
      if (v <= 0) return v === 0 ? 'NULL' : '(not mapped)';
      const to = strip(t.to), out: any = { value: p.fmt(v) };
      if (p.mapped(v)) {
        const nm = p.displayName(v) ?? (x.analysis.funcs.has(v) ? x.analysis.nameOf(v) : undefined);
        if (nm) out.to = nm;
        if (to.k === 'base' && (to.char || to.utf) || to.k === 'void') { const s = stringAt(p, v, 1, 400); if (s) out.string = s.text; }
        if (to.k === 'struct' && to.complete && depth < 1 && db.size(to) && db.size(to) <= 512) out.target = typedValue(x, v, to, depth + 1, budget);
      } else out.to = '(outside the image)';
      return out;
    }
    case 'array': {
      const of = strip(t.of), sz = db.size(of), n = Math.max(0, t.n);
      if (of.k === 'base' && (of.char || of.utf) && sz <= 4) {
        const b = bytes(n * sz);
        if (!b) return '(not mapped)';
        const s = sz === 1 ? Buffer.from(b).toString('latin1') : sz === 2 ? Buffer.from(b).toString('utf16le') : [...Array(Math.floor(b.length / 4))].map((_, i) => String.fromCodePoint(Math.min(0x10ffff, new DataView(b.buffer, b.byteOffset).getUint32(i * 4, le)))).join('');
        return s.replace(/\0[\s\S]*$/, '');
      }
      const out: any[] = [];
      for (let i = 0; i < Math.min(n, 256); i++) out.push(typedValue(x, at + i * sz, of, depth, budget));
      if (n > 256) out.push(`… ${n - 256} more elements`);
      return out;
    }
    case 'struct': {
      if (!t.complete) return '(incomplete structure)';
      const out: any = {};
      for (const f of t.fields) {
        const name = f.name || `field_${f.off.toString(16)}`;
        if (f.bits) { const sz = db.size(f.type), v = int(sz, false); out[name] = typeof v === 'number' ? Math.floor(v / 2 ** (f.bitOff ?? 0)) % 2 ** f.bits : v; continue; }
        out[name] = typedValue(x, at + f.off, f.type, depth, budget);
      }
      return out;
    }
    case 'func': return `(code at ${p.fmt(at)})`;
    default: return null;
  }
}

export const TARGET = t.str('target: path, identifier (t1), name or hash; the current target by default');

/** Short identity of a target. */
export function identity(x: Target): any {
  const d: any = { id: x.id, name: x.name, type: `${x.ident.type} — ${x.ident.desc}`, size: `${sizeText(x.data.length)}`, sha256: x.sha256 };
  if (x.isNative) {
    try {
      const p = x.program;
      d.architecture = `${p.arch.display}, ${plural(p.arch.bits, 'bit')}, ${p.arch.le ? 'little' : 'big'}-endian (${p.arch.lang})`;
      d.base = p.fmt(p.imageBase);
      if (p.entry !== undefined) d.entry = p.fmt(p.entry);
      d.segments = p.segs.length; d.imports = p.imports.length; d.exports = p.exports.length;
    } catch (e: any) { d.note = e.message; }
  }
  return d;
}
const NEXT: Record<string, string[]> = {
  pe: ['inspect', 'functions', 'strings', 'decompile'], elf: ['inspect', 'functions', 'strings', 'decompile'], macho: ['inspect', 'functions', 'strings', 'decompile'], dotnet: ['dotnet'], class: ['java'], jar: ['java'], apk: ['android'], dex: ['android'], pyc: ['python'], wasm: ['wasm'], zip: ['unpack'], sqlite: ['sqlite'],
  aar: ['java'], war: ['java'], aab: ['android'], axml: ['android'], arsc: ['android'], ipa: ['ios'], pdb: ['pdb'], swf: ['swf', 'swf view=classes', 'unpack'], ppdb: ['pdb', 'pdb view=functions'], llvmbc: ['llvm', 'llvm view=functions'], llvmbcw: ['llvm'], lua: ['lua'], luac: ['lua'], luajit: ['lua'], hermes: ['hermes'], beam: ['beam'], evm: ['evm'], il2cpp: ['il2cpp'], js: ['js'], ts: ['js'], pdf: ['pdf'], ole: ['ole', 'deobfuscate'], doc: ['ole', 'deobfuscate'], xls: ['ole', 'deobfuscate'], ppt: ['ole'], docx: ['ole', 'deobfuscate'], xlsx: ['ole'], pptx: ['ole'], pcap: ['pcap'], pcapng: ['pcap'], uefi: ['uefi'], evtx: ['windows_artifact'], lnk: ['windows_artifact'], regf: ['windows_artifact'], mft: ['windows_artifact'], jumplist: ['windows_artifact'], recycle: ['windows_artifact'], minidump: ['windows_artifact'], har: ['har'], openapi: ['har'], graphql: ['har'], v8cache: ['v8cache'], bplist: ['decode'], plist: ['decode'], pem: ['decode'], cbor: ['decode'], javaser: ['decode'], pickle: ['decode', 'model', 'model view=source'], tfrecord: ['decode'], hdf5: ['model', 'decode'], mar: ['model', 'unpack'],
  mitm: ['har', 'endpoints'],
  powershell: ['deobfuscate', 'iocs'], batch: ['deobfuscate', 'iocs'], vbs: ['deobfuscate', 'iocs'], qlog: ['har'], saz: ['har', 'endpoints'],
  spirv: ['gpu', 'gpu view=code'], dxbc: ['gpu'], metallib: ['gpu'], gpuobj: ['gpu'], fatbin: ['gpu'], ptx: ['gpu'], sigrok: ['signal'], vcd: ['signal'], nib: ['apple_resources'], bom: ['apple_resources'], linux: ['linux_kernel', 'linux_kernel view=open', 'unpack'], hap: ['harmony', 'unpack'], ohpkg: ['harmony', 'unpack'], abc: ['harmony', 'harmony view=classes'], png: ['image_diff other=…'],
  one: ['decode', 'unpack', 'iocs'], a3x: ['decode', 'unpack', 'iocs'], innosetup: ['decode', 'unpack'], glb: ['decode', 'unpack'], ktx: ['decode', 'unpack'], dds: ['decode', 'unpack'], bink: ['decode', 'unpack'], vkcache: ['decode'], labview: ['decode', 'unpack'], auditd: ['decode', 'iocs'], k8saudit: ['decode', 'iocs'],
  md: ['decode', 'unpack', 'functions', 'decompile'], n64: ['decode', 'unpack', 'functions', 'decompile'], nds: ['decode', 'unpack', 'functions'], xar: ['package', 'unpack'], esp: ['firmware', 'functions', 'strings'],
};
/** Cases that take precedence over the type: packed executable, installer, memory dump. */
function special(x: Target): string[] | null {
  if (isCore(x.data)) return ['windows_artifact', 'find_keys', 'iocs', 'strings'];
  if (x.ident.type === 'esedb' && /(^|[\\/])srudb\.dat$/i.test(x.path)) return ['windows_artifact', 'decode'];
  if ((x.ident.type === 'pe' || x.ident.type === 'elf' || x.ident.type === 'macho') && denoAt(x.data) >= 0) return ['decode', 'unpack', 'triage'];
  if (x.ident.type === 'pe' || x.ident.type === 'elf') { if (isUpx(x.data)) return ['unpack action=open', 'inspect', 'triage']; if (x.data.indexOf('NullsoftInst', 0, 'latin1') > 0) return ['unpack', 'extract_firmware out=…', 'triage']; }
  return null;
}
const CAT: Record<string, string[]> = { archive: ['unpack', 'scan_embedded'], filesystem: ['unpack', 'extract_firmware'], firmware: ['extract_firmware', 'scan_embedded', 'cpu_guess'], model: ['model', 'model view=layers', 'model view=tensors'] };

export const sessionTools: Tool[] = [
  {
    name: 'open', group: 'session', title: 'Open a target', core: true,
    desc: 'Opens a file (any format): identity, hashes, architecture and recommended steps. Raw binary: give lang (e.g. ARM:LE:32:Cortex) and base.',
    input: { path: t.req('file path'), arch: t.str('slice of a universal Mach-O (arm64, x86_64)'), lang: t.str('SLEIGH language for a raw binary (see languages)'), base: t.int('base address of a raw binary'), entry: t.int('entry point of a raw binary') },
    run: (a, c) => {
      const x = c.session.open(a.path, Object.fromEntries(Object.entries({ arch: a.arch, lang: a.lang, base: a.base, entry: a.entry }).filter(([, v]) => v !== undefined)));
      const known = c.session.db.notes(x.sha256).length;
      // Bundled application (Bun, pkg, nexe, Node SEA, .NET single-file, AutoIt, AutoHotkey, Inno Setup, Burn, PS2EXE): reported right at
      // opening. A Delphi program (forms) or the resources of a .NET assembly are not one.
      let pk: Packed | null = null;
      if (/^(pe|elf|macho|dotnet)$/.test(x.ident.type)) try { pk = packedOf(x.data, x.ident.type); if (pk?.kind === '.NET resources' || pk?.kind === 'Delphi') pk = null; } catch { pk = null; }
      return { data: { ...identity(x), entropy: entropy(x.data), ...(pk ? { bundled_app: { kind: pk.kind, files: pk.files.length, ...(pk.anomalies.length ? { anomalies: pk.anomalies.length } : {}) } } : {}), ...(known ? { annotations: `${plural(known, 'annotation')} recovered from a previous session` } : {}) }, next: (pk ? ['decode', 'unpack', 'triage'] : null) ?? special(x) ?? NEXT[x.ident.type] ?? (x.isNative ? NEXT.elf : CAT[x.ident.category] ?? ['identify', 'strings', 'scan_embedded', 'cpu_guess']) };
    },
  },
  { name: 'targets', group: 'session', title: 'Targets', core: true, desc: 'Lists the open targets and those already seen.', input: { known: t.bool('include the targets of past sessions', { def: false }) }, run: (a, c) => ({ data: { open: [...c.session.targets.values()].map((x) => ({ id: x.id, name: x.name, type: x.ident.type, size: x.data.length, current: x === c.session.current, analyzed: x.analyzed })), ...(a.known ? { known: c.session.db.targets().map((x) => ({ name: x.name, type: x.kind, sha: x.sha.slice(0, 12), path: x.path })) } : {}) } }) },
  { name: 'close', group: 'session', title: 'Close a target', desc: 'Closes a target and frees its memory (annotations and evidence kept).', input: { target: TARGET }, run: (a, c) => { const x = c.target(); c.session.close(x.id); return { data: { closed: x.name } }; } },
  { name: 'status', group: 'session', title: 'Status', desc: 'Opsis status: targets, knowledge base, engines, policy.', input: {}, run: (_a, c) => ({ data: { version: VERSION, node: process.version, targets: c.session.targets.size, base: c.session.db.stats(), policy: c.session.policy, memory: human(process.memoryUsage().rss), file: c.session.db.path } }) },
  {
    name: 'identify', group: 'triage', title: 'Identifier', core: true, desc: 'Identifies a file or a whole folder: format, hashes, entropy.', input: { target: TARGET, path: t.str('folder to inventory'), limit: t.int('maximum number of files', { def: 200 }) },
    run: async (a, c) => {
      if (!a.path) { const x = c.target(); return { data: { ...identity(x), ...x.hashes, entropy: entropy(x.data) } }; }
      const { readdirSync, statSync, openSync, readSync, closeSync } = await import('node:fs');
      const { join, relative } = await import('node:path');
      const { identify } = await import('../formats/identify.ts');
      const root = c.session.path(a.path), out: any[] = [];
      const walk = (d: string, depth: number) => {
        for (const n of readdirSync(d)) {
          if (out.length >= a.limit || depth > 12) return;
          const p = join(d, n);
          let st; try { st = statSync(p); } catch { continue; }
          if (st.isDirectory()) { walk(p, depth + 1); continue; }
          const b = Buffer.alloc(Math.min(st.size, 1 << 20)), fd = openSync(p, 'r');
          try { readSync(fd, b, 0, b.length, 0); } finally { closeSync(fd); }
          const i = identify(b, n);
          out.push({ file: relative(root, p), type: i.type, description: i.desc, size: st.size });
        }
      };
      if (statSync(root).isDirectory()) walk(root, 0); else throw new InputError('“path” must be a folder; for a file, use target.');
      return { data: out, limits: out.length >= a.limit ? [`list limited to ${plural(a.limit, 'file')}`] : [] };
    },
  },
  {
    name: 'read', group: 'data', title: 'Read bytes', core: true, desc: 'Reads memory or the file: hexadecimal, integers, strings, pointers; or applies a C type at the address (type=“IMAGE_DOS_HEADER”, “struct foo[4]”…) and shows each field.', input: { target: TARGET, at: t.req('address, name, or file:0x… (offset in the file)'), size: t.int('bytes', { def: 128, min: 1, max: 65536 }), as: t.oneOf(['hex', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64', 'ptr', 'string', 'utf16', 'base64'], 'interpretation', { def: 'hex' }), type: t.str('C type applied at the address (struct, union, array, pointer, enumeration…); types defined with “types” or known ones (Win32, libc, JNI)') },
    run: (a, c) => {
      const x = c.target();
      if (a.type) {
        if (!x.isNative || /^(?:file|off):/i.test(a.at)) throw new InputError('type= applies to an address of a native target (PE, ELF, Mach-O, raw binary).');
        const p = x.program, at = x.addr(a.at);
        let ty: CType;
        try { ty = p.types.parseType(a.type); } catch (e: any) { throw new InputError(`Unreadable type “${a.type}”: ${e.message}`); }
        const size = p.types.size(ty);
        if (!size) throw new InputError(`Type “${a.type}” of unknown size (incomplete declaration?). Define the structure with “types”.`);
        if (!p.read(at, Math.min(size, 1))) throw new InputError(`Address ${p.fmt(at)} not mapped.`);
        return { data: { address: p.fmt(at), type: p.types.fmt(ty), size: size, value: typedValue(x, at, ty, 0, { n: 0 }) } };
      }
      const fo = /^(?:file|off):/i.test(a.at) || !x.isNative;
      if (fo) {
        const o = Number(String(a.at).replace(/^\w+:/, ''));
        const b = x.data.subarray(o, o + a.size);
        if (!b.length) throw new InputError('Offset outside the file.');
        return { text: a.as === 'base64' ? Buffer.from(b).toString('base64') : a.as === 'string' ? Buffer.from(b).toString('utf8') : hexdump(b, o) };
      }
      const p = x.program, at = x.addr(a.at), b = p.read(at, a.size);
      if (!b) throw new InputError(`Address ${p.fmt(at)} not mapped.`);
      if (a.as === 'hex') return { text: hexdump(b, p.va(at)) };
      if (a.as === 'string') return { text: p.cstr(at, a.size) };
      if (a.as === 'utf16') return { text: p.wstr(at, a.size) };
      if (a.as === 'base64') return { text: Buffer.from(b).toString('base64') };
      if (a.as === 'ptr') { const out: any[] = []; for (let i = 0; i + p.psize <= b.length; i += p.psize) { const v = p.ptr(at + i); out.push({ address: p.fmt(at + i), value: p.fmt(Math.max(0, v)), to: v > 0 && p.mapped(v) ? x.analysis.nameOf(v) : '' }); } return { data: out }; }
      const n = { u8: 1, u16: 2, u32: 4, u64: 8, f32: 4, f64: 8 }[a.as as 'u8'], dv = new DataView(b.buffer, b.byteOffset, b.length), le = p.arch.le, v: any[] = [];
      for (let i = 0; i + n <= b.length; i += n) v.push(a.as === 'u8' ? b[i] : a.as === 'u16' ? dv.getUint16(i, le) : a.as === 'u32' ? dv.getUint32(i, le) : a.as === 'u64' ? '0x' + dv.getBigUint64(i, le).toString(16) : a.as === 'f32' ? dv.getFloat32(i, le) : dv.getFloat64(i, le));
      return { data: { address: p.fmt(at), values: v } };
    },
  },
  {
    name: 'search_bytes', group: 'data', title: 'Search bytes', desc: 'Looks for a hexadecimal pattern (?? = any) or an ASCII/UTF-16 text in the file, and in every file inside a package or an archive.', input: { target: TARGET, hex: t.str('pattern, e.g. “48 8b ?? 05”'), text: t.str('text'), utf16: t.bool('text in UTF-16', { def: false }), limit: t.int('results', { def: 50 }) },
    run: (a, c) => {
      const x = c.target();
      if (!a.hex && !a.text) throw new InputError('Give hex or text.');
      const pat = a.hex ? parsePattern(a.hex) : { bytes: Buffer.from(a.text, a.utf16 ? 'utf16le' : 'utf8'), mask: new Uint8Array(Buffer.byteLength(a.text, a.utf16 ? 'utf16le' : 'utf8')).fill(0xff) };
      const out: any[] = [];
      for (let i = 0; out.length < a.limit;) { const o = findPattern(x.data, pat, i); if (o < 0) break; const ad = x.isNative ? x.program.fromFileOff(o) : -1; const f = ad >= 0 && x.analyzed ? x.analysis.containing(ad) : undefined; out.push({ offset: '0x' + o.toString(16), address: ad >= 0 ? x.program.fmt(ad) : '', function: f ? x.analysis.display(f) : '', bytes: x.data.subarray(o, o + Math.min(16, pat.bytes.length + 8)).toString('hex') }); i = o + 1; }
      const left = newLeft(); let full = out.length >= a.limit;
      if (!full && isBox(x)) for (const p of piecesOf(x, left, { signal: c.signal })) { for (let i = 0; ;) { const o = findPattern(p.data, pat, i); if (o < 0) break; if (out.length >= a.limit) { full = true; break; } out.push({ file: p.path, offset: '0x' + o.toString(16), bytes: p.data.subarray(o, o + Math.min(16, pat.bytes.length + 8)).toString('hex') }); i = o + 1; } if (full) break; }
      return { data: out.length ? out : 'no occurrence', limits: [...(full ? [`stopped at the first ${plural(a.limit, 'occurrence')} (raise “limit”)`] : []), ...leftNotes(left)] };
    },
  },
  {
    name: 'evidence', group: 'knowledge', title: 'Evidence', core: true, desc: 'Reads back a piece of evidence (ev_…) in chunks, or lists the target\'s evidence.', input: { id: t.str('ev_… identifier'), offset: t.int('offset in characters', { def: 0 }), size: t.int('characters', { def: 24000 }), tool: t.str('filter by tool'), target: TARGET, limit: t.int('count', { def: 40 }) },
    run: (a, c) => {
      if (!a.id) { let sha: string | undefined; try { sha = c.target().sha256; } catch { /* all */ } return { data: c.session.db.listEvidence(sha, a.limit, a.tool).map((e) => ({ id: e.id, tool: e.tool, args: JSON.stringify(e.args).slice(0, 90), date: new Date(e.ts).toISOString().slice(0, 19), size: e.size })), noEvidence: true }; }
      const e = c.session.db.evidence(a.id);
      if (!e) throw new InputError(`Unknown evidence: ${a.id}`);
      const body = typeof e.result === 'string' ? e.result : JSON.stringify(e.result, null, 1);
      return { text: `${a.id} · ${e.tool} ${JSON.stringify(e.args)} · sha256 ${e.sha} · ${new Date(e.ts).toISOString()}\n${body.slice(a.offset, a.offset + a.size)}${body.length > a.offset + a.size ? `\n[${plural(body.length - a.offset - a.size, 'character')} left, offset ${a.offset + a.size}]` : ''}`, noEvidence: true };
    },
  },
  { name: 'evidence_export', group: 'knowledge', title: 'Export the evidence', writes: true, desc: 'Writes a JSON export of all the evidence, annotations and questions of the target.', input: { target: TARGET, path: t.req('output file') }, run: async (a, c) => { const x = c.target(), db = c.session.db, { existsSync } = await import('node:fs'); const f = c.session.path(a.path); if (existsSync(f)) throw new InputError(`“${f}” already exists: choose another name.`); c.session.need('write', 'the export'); const ev = db.listEvidence(x.sha256, 100000).map((e) => db.evidence(e.id)); writeNew(f, JSON.stringify({ format: 'opsis-evidence-1', target: { name: x.name, ...x.hashes, size: x.data.length, type: x.ident }, evidence: ev, notes: db.notes(x.sha256), unknowns: db.unknowns(x.sha256) }, null, 1)); return { data: { file: f, evidence: ev.length }, noEvidence: true }; } },
  { name: 'unknown', group: 'knowledge', title: 'Open questions', core: true, desc: 'Register of unresolved questions: add, resolve, list.', input: { target: TARGET, add: t.str('new question'), id: t.int('question to update'), status: t.oneOf(['open', 'resolved', 'abandoned'], 'new state'), resolution: t.str('answer'), evidence: t.str('ev_… evidence') }, run: (a, c) => { const x = c.target(), db = c.session.db; if (a.add) return { data: { id: db.addUnknown(x.sha256, a.add) }, noEvidence: true }; if (a.id !== undefined) { if (a.evidence && !db.evidence(a.evidence)) throw new InputError(`Unknown evidence: ${a.evidence}`); if (a.status === 'resolved' && !a.resolution) throw new InputError('A resolved question must give “resolution”.'); if (!db.updateUnknown(a.id, a.status ?? 'open', a.resolution, a.evidence)) throw new InputError('Unknown question.'); } return { data: db.unknowns(x.sha256).map((u) => ({ id: u.id, state: u.status, question: u.question, response: u.resolution, evidence: u.evidence })), noEvidence: true }; } },
];

export function metaTools(reg: Registry): Tool[] {
  return [
    { name: 'tools', group: 'session', title: 'Catalog', desc: 'Lists every tool by group.', input: { group: t.str('group') }, run: (a) => ({ text: Object.entries(GROUPS).filter(([g]) => !a.group || g === a.group).map(([g, n]) => { const l = reg.list((x) => x.group === g); return l.length ? `## ${n} (${g})\n${l.map((x) => `- ${x.name} — ${x.desc}`).join('\n')}` : ''; }).filter(Boolean).join('\n\n') }) },
    { name: 'catalog_size', group: 'session', hidden: true, title: 'Size', desc: 'Size of the catalog in tokens.', input: {}, run: () => { const s = JSON.stringify(reg.list((x) => !!x.core).map((x) => ({ name: x.name, description: x.desc, inputSchema: reg.schema(x) }))); return { data: { tokens: tokens(s) } }; } },
  ];
}
