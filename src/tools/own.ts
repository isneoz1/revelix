// What each kind of file is read with: one table for the next steps, the report, the guide and “decode”, and what the
// general tools (functions, decompile, xrefs, classes…) become on a target that is not native code.
import { InputError } from '../core/schema.ts';
import { render } from '../core/render.ts';
import type { Ctx, Out, Registry } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { boxSummary, isBox } from './inside.ts';
import { sizeText } from '../util/bin.ts';
import { plural } from '../util/cut.ts';

const SITE = ['website', 'website view=api', 'har', 'endpoints'];
/** Next steps shown when a target opens. */
export const NEXT: Record<string, string[]> = {
  pe: ['inspect', 'functions', 'strings', 'decompile'], elf: ['inspect', 'functions', 'strings', 'decompile'], macho: ['inspect', 'functions', 'strings', 'decompile'], dotnet: ['dotnet', 'dotnet view=types', 'dotnet view=methods'], class: ['java', 'java view=class name=…', 'java view=methods'], jar: ['java', 'java view=classes', 'java view=methods'], apk: ['android', 'android view=manifest', 'android view=classes'], dex: ['android', 'android view=classes'], pyc: ['python'], wasm: ['wasm', 'wasm view=functions'], zip: ['unpack'], sqlite: ['sqlite'],
  aar: ['java'], war: ['java'], aab: ['android'], axml: ['android'], arsc: ['android'], ipa: ['ios'], pdb: ['pdb'], swf: ['swf', 'swf view=classes', 'unpack'], ppdb: ['pdb', 'pdb view=functions'], llvmbc: ['llvm', 'llvm view=functions'], llvmbcw: ['llvm'], lua: ['lua'], luac: ['lua'], luajit: ['lua'], hermes: ['hermes', 'hermes view=functions'], beam: ['beam', 'beam view=source'], evm: ['evm', 'evm view=decompile'], il2cpp: ['il2cpp', 'il2cpp view=classes'], js: ['js', 'js view=modules', 'js view=functions'], ts: ['js'], sourcemap: ['js view=sourcemap'], pdf: ['pdf'],
  ole: ['ole', 'deobfuscate'], doc: ['ole', 'deobfuscate'], xls: ['ole', 'deobfuscate'], ppt: ['ole'], docx: ['ole', 'deobfuscate'], xlsx: ['ole'], pptx: ['ole'], pcap: ['pcap'], pcapng: ['pcap'], uefi: ['uefi'], evtx: ['windows_artifact', 'sigma'], lnk: ['windows_artifact'], regf: ['windows_artifact'], mft: ['windows_artifact'], jumplist: ['windows_artifact'], recycle: ['windows_artifact'], minidump: ['windows_artifact'], ips: ['windows_artifact'], crash: ['windows_artifact'],
  har: SITE, mitm: SITE, saz: SITE, burp: SITE, mhtml: ['website', 'website view=files', 'unpack'], webarchive: ['website', 'website view=files', 'unpack'], warc: ['website', 'website view=files', 'unpack'], html: ['website', 'website view=links', 'secrets', 'iocs'], openapi: ['har', 'endpoints'], graphql: ['har'], qlog: ['har'], pwtrace: ['har', 'website', 'unpack'],
  baml: ['decode'], dill: ['dart', 'dart view=source', 'dart view=packages'], v8cache: ['v8cache', 'v8cache view=strings'], bplist: ['decode'], plist: ['decode'], pem: ['decode'], cbor: ['decode'], javaser: ['decode'], pickle: ['decode', 'model', 'model view=source'], tfrecord: ['decode'], hdf5: ['model', 'decode'], mar: ['model', 'unpack'],
  powershell: ['deobfuscate', 'iocs'], batch: ['deobfuscate', 'iocs'], vbs: ['deobfuscate', 'iocs'],
  spirv: ['gpu', 'gpu view=code'], dxbc: ['gpu'], metallib: ['gpu'], gpuobj: ['gpu'], fatbin: ['gpu'], ptx: ['gpu'], sigrok: ['signal'], vcd: ['signal'], nib: ['apple_resources'], bom: ['apple_resources'], linux: ['linux_kernel', 'functions', 'linux_kernel view=open', 'unpack'], hap: ['harmony', 'unpack'], ohpkg: ['harmony', 'unpack'], abc: ['harmony', 'harmony view=classes'], png: ['image_diff other=…'],
  one: ['decode', 'unpack', 'iocs'], a3x: ['decode', 'unpack', 'iocs'], innosetup: ['decode', 'unpack'], glb: ['decode', 'unpack'], ktx: ['decode', 'unpack'], dds: ['decode', 'unpack'], bink: ['decode', 'unpack'], vkcache: ['decode'], labview: ['decode', 'unpack'], auditd: ['decode', 'iocs'], k8saudit: ['decode', 'iocs'],
  md: ['decode', 'unpack', 'functions', 'decompile'], n64: ['decode', 'unpack', 'functions', 'decompile'], nds: ['decode', 'unpack', 'functions'], xar: ['package', 'unpack'], esp: ['firmware', 'functions', 'strings'],
};

type Call = [tool: string, args: any];
const OWN: Record<string, Call> = (() => {
  const o: Record<string, Call> = {}, put = (types: string, tool: string, args: any = {}) => { for (const k of types.split(' ')) o[k] = [tool, args]; };
  put('dotnet', 'dotnet'); put('class jar war aar', 'java'); put('apk aab dex axml arsc', 'android'); put('ipa', 'ios'); put('pyc', 'python', { view: 'overview' });
  put('wasm', 'wasm'); put('hermes', 'hermes'); put('v8cache', 'v8cache'); put('dill', 'dart'); put('beam', 'beam'); put('lua luac luajit', 'lua', { view: 'overview' }); put('evm', 'evm'); put('il2cpp', 'il2cpp'); put('js ts', 'js'); put('swf', 'swf'); put('llvmbc llvmbcw', 'llvm');
  put('pdb ppdb', 'pdb'); put('pdf', 'pdf'); put('ole doc xls ppt docx xlsx pptx', 'ole'); put('sqlite', 'sqlite'); put('pcap pcapng', 'pcap'); put('uefi', 'uefi'); put('esp', 'firmware'); put('pickle', 'model');
  put('spirv dxbc metallib gpuobj fatbin ptx', 'gpu'); put('sigrok vcd', 'signal'); put('nib', 'apple_resources'); put('bom', 'apple_resources', { limit: 100 }); put('linux', 'linux_kernel'); put('hap ohpkg abc', 'harmony');
  put('evtx lnk regf mft jumplist recycle minidump ips crash', 'windows_artifact'); put('har mitm saz burp mhtml webarchive warc html', 'website'); put('openapi graphql qlog pwtrace', 'har');
  return o;
})();
/** The tool made for this target, and the view that sums it up. */
export function ownTool(x: Target): Call | undefined { return OWN[x.ident.type] ?? (x.ident.category === 'model' && x.ident.type !== 'tfrecord' ? ['model', {}] : undefined); }
/** The tool that always has something to say about this target: its own one, else its structure or its content. */
export function bestTool(x: Target): Call | undefined { return ownTool(x) ?? (x.isNative ? ['inspect', {}] : /^(archive|filesystem|firmware)$/.test(x.ident.category) || isBox(x) ? ['unpack', { limit: 200 }] : undefined); }

// ───── The general tools on managed code and bytecode ─────
interface Family {
  what: string;
  /** Functions or methods; source of one; its instructions; who uses a name. */
  list?: (a: any) => Call; show?: (n: string, a: any) => Call; asm?: (n: string, a: any) => Call; refs?: (n: string, a: any) => Call;
  classes?: (a: any) => Call; klass?: (n: string, a: any) => Call; search?: (q: string, a: any) => Call; all?: (a: any) => Call; info: Call;
  /** Where its string constants are listed, and what protects the file or tells who made it. */
  strings?: string; guard?: Call;
}
const pg = (a: any) => Object.fromEntries(['filter', 'limit', 'offset'].filter((k) => a[k] !== undefined).map((k) => [k, a[k]]));
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const FAMILIES: Record<string, Family> = {
  java: { what: 'Java bytecode', list: (a) => ['java', { view: 'methods', ...pg(a) }], show: (n) => ['java', { view: 'method', name: n }], asm: (n) => ['java', { view: 'bytecode', name: n }], refs: (n, a) => ['java', { view: 'xrefs', name: esc(n), ...pg(a) }], classes: (a) => ['java', { view: 'classes', ...pg(a) }], klass: (n) => ['java', { view: 'class', name: n }], search: (q, a) => ['java', { view: 'search', filter: q, limit: a.limit }], all: (a) => ['java', { view: 'export', out: a.out, filter: a.filter, max: a.max }], info: ['java', {}], strings: 'java', guard: ['java', { view: 'signature' }] },
  android: { what: 'Android bytecode', list: (a) => ['android', { view: 'methods', ...pg(a) }], show: (n) => ['android', { view: 'method', name: n }], asm: (n) => ['android', { view: 'smali', name: n }], refs: (n, a) => ['android', { view: 'xrefs', name: esc(n), ...pg(a) }], classes: (a) => ['android', { view: 'classes', ...pg(a) }], klass: (n) => ['android', { view: 'class', name: n }], search: (q, a) => ['android', { view: 'search', filter: q, limit: a.limit }], all: (a) => ['android', { view: 'export', out: a.out, filter: a.filter, max: a.max }], info: ['android', {}], strings: 'android', guard: ['exposure', {}] },
  dotnet: { what: '.NET code (IL)', list: (a) => ['dotnet', { view: 'methods', ...pg(a) }], show: (n) => ['dotnet', { view: 'method', name: n }], asm: (n) => ['dotnet', { view: 'il', name: n }], refs: (n, a) => ['dotnet', { view: 'xrefs', name: esc(n.replace(/::/g, '.')), ...pg(a) }], classes: (a) => ['dotnet', { view: 'types', ...pg(a) }], klass: (n) => ['dotnet', { view: 'type', name: n }], search: (q, a) => ['dotnet', { view: 'search', filter: q, limit: a.limit }], all: (a) => ['dotnet', { view: 'export', out: a.out, filter: a.filter }], info: ['dotnet', {}], strings: 'dotnet' },
  python: { what: 'Python bytecode', list: () => ['python', { view: 'overview' }], show: (n) => ['python', { view: 'source', name: n }], asm: (n) => ['python', { view: 'disassemble', name: n }], info: ['python', { view: 'overview' }] },
  wasm: { what: 'WebAssembly', list: (a) => ['wasm', { view: 'functions', ...pg(a) }], show: (n) => ['wasm', { view: 'decompile', name: [n] }], asm: (n) => ['wasm', { view: 'wat', name: [n] }], refs: (n) => ['wasm', { view: 'callers', name: [n] }], classes: (a) => ['wasm', { view: 'types', ...pg(a) }], all: (a) => ['wasm', { view: 'export', out: a.out, filter: a.filter }], info: ['wasm', {}], strings: 'wasm' },
  hermes: { what: 'Hermes bytecode', list: (a) => ['hermes', { view: 'functions', ...pg(a) }], show: (n) => ['hermes', { view: 'decompile', name: [n] }], asm: (n) => ['hermes', { view: 'disassemble', name: [n] }], refs: (n, a) => ['hermes', { view: 'xrefs', filter: esc(n), limit: a.limit }], search: (q, a) => ['hermes', { view: 'xrefs', filter: q, limit: a.limit }], all: (a) => ['hermes', { view: 'export', out: a.out, filter: a.filter }], info: ['hermes', {}] },
  js: { what: 'JavaScript', list: (a) => ['js', { view: 'functions', ...pg(a) }], show: (n) => ['js', { view: 'function', name: n }], refs: (n) => ['js', { view: 'refs', name: n }], search: (q, a) => ['js', { view: 'search', filter: q, limit: a.limit }], all: (a) => ['js', { view: 'unbundle', out: a.out }], info: ['js', {}] },
  lua: { what: 'Lua bytecode', list: () => ['lua', { view: 'overview' }], show: () => ['lua', { view: 'source' }], asm: () => ['lua', { view: 'disassemble' }], info: ['lua', { view: 'overview' }] },
  beam: { what: 'Erlang bytecode', list: (a) => ['beam', { view: 'functions', limit: a.limit, offset: a.offset }], show: (n) => ['beam', { view: 'source', name: n }], asm: (n) => ['beam', { view: 'asm', name: n }], info: ['beam', {}] },
  evm: { what: 'EVM bytecode', list: () => ['evm', { view: 'functions' }], show: (n) => ['evm', { view: 'decompile', name: n }], asm: () => ['evm', { view: 'disassemble' }], info: ['evm', {}] },
  il2cpp: { what: 'Unity metadata', list: (a) => ['il2cpp', { view: 'methods', ...pg(a) }], show: (n) => ['il2cpp', { view: 'class', name: n }], classes: (a) => ['il2cpp', { view: 'classes', ...pg(a) }], klass: (n) => ['il2cpp', { view: 'class', name: n }], info: ['il2cpp', {}], strings: 'il2cpp' },
  swf: { what: 'Flash bytecode', list: (a) => ['swf', { view: 'classes', ...pg(a) }], show: (n) => ['swf', { view: 'class', name: n }], asm: (n) => ['swf', { view: 'disassemble', name: n }], classes: (a) => ['swf', { view: 'classes', ...pg(a) }], klass: (n) => ['swf', { view: 'class', name: n }], search: (q, a) => ['swf', { view: 'search', filter: q, limit: a.limit }], all: (a) => ['swf', { view: 'export', out: a.out }], info: ['swf', {}] },
  llvm: { what: 'LLVM bitcode', list: (a) => ['llvm', { view: 'functions', ...pg(a) }], show: (n) => ['llvm', { view: 'function', name: n }], asm: (n) => ['llvm', { view: 'function', name: n }], refs: (n, a) => ['llvm', { view: 'search', filter: esc(n), limit: a.limit }], classes: (a) => ['llvm', { view: 'types', ...pg(a) }], search: (q, a) => ['llvm', { view: 'search', filter: q, limit: a.limit }], all: (a) => ['llvm', { view: 'export', out: a.out }], info: ['llvm', {}] },
  harmony: { what: 'Ark bytecode', list: (a) => ['harmony', { view: 'classes', ...pg(a) }], show: (n) => ['harmony', { view: 'class', name: n }], classes: (a) => ['harmony', { view: 'classes', ...pg(a) }], klass: (n) => ['harmony', { view: 'class', name: n }], info: ['harmony', {}], strings: 'harmony' },
  pdb: { what: 'debugging symbols', list: (a) => ['pdb', { view: 'functions', ...pg(a) }], show: (n) => ['pdb', { view: 'function', name: n }], classes: (a) => ['pdb', { view: 'types', ...pg(a) }], klass: (n) => ['pdb', { view: 'type', name: n }], info: ['pdb', {}] },
  gpu: { what: 'GPU code', list: () => ['gpu', {}], show: () => ['gpu', { view: 'source' }], asm: () => ['gpu', { view: 'code' }], info: ['gpu', {}] },
  dart: { what: 'a Dart kernel file', list: (a) => ['dart', { view: 'members', ...pg(a) }], show: (n) => ['dart', { view: 'source', name: n }], classes: (a) => ['dart', { view: 'classes', ...pg(a) }], search: (q, a) => ['dart', { view: 'strings', filter: q, limit: a.limit }], all: (a) => ['dart', { view: 'source', out: a.out, filter: a.filter }], info: ['dart', {}] },
  v8cache: { what: 'V8 bytecode', info: ['v8cache', {}], strings: 'v8cache' },
};
const FAMILY_OF: Record<string, string> = { dotnet: 'dotnet', class: 'java', jar: 'java', war: 'java', aar: 'java', apk: 'android', aab: 'android', dex: 'android', pyc: 'python', wasm: 'wasm', hermes: 'hermes', js: 'js', ts: 'js', lua: 'lua', luac: 'lua', luajit: 'lua', beam: 'beam', evm: 'evm', il2cpp: 'il2cpp', swf: 'swf', llvmbc: 'llvm', llvmbcw: 'llvm', hap: 'harmony', ohpkg: 'harmony', abc: 'harmony', pdb: 'pdb', ppdb: 'pdb', spirv: 'gpu', dxbc: 'gpu', metallib: 'gpu', gpuobj: 'gpu', fatbin: 'gpu', ptx: 'gpu', v8cache: 'v8cache', dill: 'dart' };
/** Containers whose program is opened for the caller: the general tools then work on that program. */
const THROUGH: Record<string, [Call, string]> = { linux: [['linux_kernel', { view: 'open' }], 'the kernel it holds'], ipa: [['ios', { view: 'open' }], 'the main program of the application'] };

/** What a general tool becomes in a family; several names give several calls. */
function callsFor(tool: string, f: Family, a: any): Call[] | null {
  const one = (c: Call | undefined | null): Call[] | null => (c ? [c] : null), names: string[] = [a.func ?? a.at ?? []].flat().map(String);
  switch (tool) {
    case 'functions': return one(f.list?.(a));
    case 'function': case 'decompile': return f.show && names.length ? names.map((n) => f.show!(n, a)) : null;
    case 'disassemble': case 'cfg': case 'pcode': return (f.asm ?? f.show) && names.length ? names.map((n) => (f.asm ?? f.show)!(n, a)) : null;
    case 'xrefs': case 'callgraph': case 'calls': case 'call_args': return f.refs && names.length ? names.map((n) => f.refs!(n, a)) : null;
    case 'trace': return a.query ? one((f.refs ?? f.search)?.(String(a.query), a)) : null;
    case 'search_code': { if (!a.query) return null; const q = String(a.query), l = [f.search?.(q, a), f.strings ? [f.strings, { view: 'strings', filter: q, limit: a.limit }] as Call : undefined].filter((k) => !!k); return l.length ? l : null; }
    case 'classes': return a.name ? one(f.klass?.(String(a.name), a)) : one(f.classes?.(a));
    case 'decompile_all': return a.out ? one(f.all?.(a)) : null;
    case 'inspect': case 'symbols': return one(f.info);
    case 'hardening': return one(f.guard);
    default: return null;
  }
}
/** Pure IL (no precompiled native code): what a processor would read in it is not code. */
function ilOnly(x: Target): boolean {
  return x.ident.type === 'dotnet' && x.slot('il-only', () => {
    try {
      const b = x.data, pe = b.readUInt32LE(0x3c), opt = pe + 24, dir = opt + (b.readUInt16LE(opt) === 0x20b ? 112 : 96) + 14 * 8, n = b.readUInt16LE(pe + 6), s0 = opt + b.readUInt16LE(pe + 20), rva = b.readUInt32LE(dir);
      for (let i = 0; i < n; i++) { const s = s0 + i * 40, va = b.readUInt32LE(s + 12), raw = b.readUInt32LE(s + 20); if (rva >= va && rva < va + Math.max(b.readUInt32LE(s + 8), b.readUInt32LE(s + 16))) { const h = raw + rva - va; return { v: !!(b.readUInt32LE(h + 16) & 1) && b.readUInt32LE(h + 64) === 0 }; } }
    } catch { /* damaged header: treated as native */ }
    return { v: false };
  }).v;
}
/** Tools that read processor instructions: on pure IL they go to the .NET tool. The structure of the file stays theirs. */
const CODE_TOOLS = new Set(['functions', 'function', 'decompile', 'disassemble', 'cfg', 'xrefs', 'callgraph', 'calls', 'call_args', 'trace', 'search_code', 'classes', 'decompile_all']);

/** Answers with the right tool a general one called on something else than native code. `first`: before trying it. */
export function forwarder(reg: Registry) {
  return async (tool: string, a: any, c: Ctx, first: boolean): Promise<Out | null> => {
    if (first && !CODE_TOOLS.has(tool)) return null;
    const x = c.target();
    if (first) {
      if (!ilOnly(x)) return null;
      // An address, or a C++ / Objective-C question, is meant for the native side
      if ([a.func ?? a.at ?? []].flat().some((v: any) => /^(?:0x[0-9a-f]+|rva:.*|file:.*)$/i.test(String(v)) && !/^(0x)?0?6[0-9a-f]{6}$/i.test(String(v)))) return null;
    }
    const f = FAMILIES[FAMILY_OF[x.ident.type] ?? ''];
    const calls = f ? callsFor(tool, f, a) : null;
    if (calls) {
      const parts: Out[] = [];
      for (const [t, args] of calls) parts.push((await reg.call(t, { ...Object.fromEntries(Object.entries(args).filter(([, v]) => v !== undefined)), target: x.id }, c.session, { signal: c.signal, progress: c.progress, raw: true })).out);
      const said = [...new Set(calls.map(([t, args]) => `${t}${args.view ? ` view=${args.view}` : ''}`))], note = `${f.what}: answered by ${said.join(' and ')}`, empty = (d: any) => Array.isArray(d) && !d.length;
      const one = parts.length === 1 ? (empty(parts[0].data) && parts[0].text === undefined ? { data: `Nothing found for ${a.query ?? a.at ?? a.func ?? a.filter ?? tool}.` } : { text: parts[0].text, data: parts[0].data }) : null;
      return { ...(one ?? (tool === 'search_code' ? { data: parts.every((p) => empty(p.data)) ? `Nothing found for ${a.query}.` : Object.fromEntries(parts.map((p, i) => [i ? 'strings' : 'names', p.data]).filter(([, v]) => !empty(v))) } : { text: parts.map((p) => p.text ?? render(p.data)).join('\n\n') })), limits: [note, ...new Set(parts.flatMap((p) => p.limits ?? []))], next: parts[0].next };
    }
    if (first) return null;
    const via = THROUGH[x.ident.type];
    if (via) {
      const y = await opened(reg, x, c, via[0]);
      if (y) { const r = (await reg.call(tool, { ...a, target: y.id }, c.session, { signal: c.signal, progress: c.progress, raw: true })).out; return { ...r, limits: [`answered on ${via[1]} (${y.name}, target ${y.id})`, ...(r.limits ?? [])] }; }
    }
    if (!f && isBox(x)) {
      const code = programs(x, c), only = code.list.length === 1 && code.whole ? code.list[0] : undefined;
      if (only) {
        const was = c.session.current, y = c.session.targets.get(x.slots.get('through') ?? '') ?? c.session.open(`${x.path}!${only.file}`);
        c.session.current = was; x.slots.set('through', y.id);
        const r = (await reg.call(tool, { ...a, target: y.id }, c.session, { signal: c.signal, progress: c.progress, raw: true })).out;
        return { ...r, limits: [`answered on the only program of this container (${y.name}, target ${y.id})`, ...(r.limits ?? [])] };
      }
    }
    throw new InputError(f ? `“${x.name}” is ${f.what}: ${tool} has no equivalent there. See ${(NEXT[x.ident.type] ?? [f.info[0]]).join(', ')}.` : advice(x, tool, c));
  };
}
/** The program behind a container, opened once and kept as long as it stays open. */
async function opened(reg: Registry, x: Target, c: Ctx, call: Call): Promise<Target | undefined> {
  const seen = c.session.targets.get(x.slots.get('through') ?? '');
  if (seen) return seen;
  const was = c.session.current;
  await reg.call(call[0], { ...call[1], target: x.id }, c.session, { signal: c.signal, progress: c.progress, raw: true });
  const y = c.session.current;
  c.session.current = was;
  if (!y || y === x) return undefined;
  x.slots.set('through', y.id);
  return y;
}
interface Inside { file: string; what: string; size: number }
/** The programs a container holds, looked for during a few seconds at most. */
const programs = (x: Target, c: Ctx): { list: Inside[]; whole: boolean } => x.slot('programs', () => { const quick = AbortSignal.any([c.signal, AbortSignal.timeout(8000)]), list: Inside[] = boxSummary(x, quick).data.code ?? []; return { list, whole: !quick.aborted }; });
/** Why a code tool has nothing to read here, and what does: the programs a container holds, the tool of this format. */
function advice(x: Target, tool: string, c: Ctx): string {
  const own = ownTool(x), what = `“${x.name}” (${x.ident.desc}) is not native code`;
  if (isBox(x)) {
    const code = programs(x, c).list;
    if (code.length) return `${what}: it is a container. ${plural(code.length, 'program')} inside: ${code.slice(0, 8).map((q) => `${q.file} (${q.what}, ${sizeText(q.size)})`).join(', ')}${code.length > 8 ? ', …' : ''}. Open one first, for example: open path=${JSON.stringify(`${x.path}!${code[0].file}`)}, then ${tool}.`;
    return `${what}: it is a container without any program${own ? `. See ${own[0]}` : '. See unpack'}.`;
  }
  const next = (NEXT[x.ident.type] ?? (own ? [own[0]] : [])).filter((s) => !s.startsWith(tool));
  return `${what}.${next.length ? ` This format is read by: ${next.join(', ')}.` : ''}${/^(data|unknown|firmware|text)$/.test(x.ident.category) && !next.length ? ' For a raw binary, reopen it with “lang” (e.g. ARM:LE:32:Cortex, MIPS:BE:32:default) and “base”; cpu_guess finds the processor.' : ''}`;
}
