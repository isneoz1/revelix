// JSON endpoints of the web interface: compact lists, code, graphs, bytes.
import type { Registry } from '../core/registry.ts';
import type { Session, Target } from '../core/session.ts';
import { InputError } from '../core/schema.ts';
import { identity } from '../tools/def-session.ts';
import { disassemble } from '../native/disasm.ts';
import { XK, XK_NAME } from '../native/analyze.ts';
import { rustInfo, rustPath, decompileRust } from '../rust/decompile.ts';
import { cutText } from '../util/cut.ts';

type Handler = (q: any, signal: AbortSignal) => any;

/** Views offered according to the target type: left tree and tabs. */
export function viewsFor(x: Target): any {
  const ty = x.ident.type, V = (label: string, tool: string, args: any = {}, extra: any = {}) => ({ label, tool, args, ...extra });
  const tree = (tool: string, args: any, field: string | null, open: any, param: string, list = false, lang = '') => ({ tool, args, field, open, param, list, lang });
  const net = ty === 'dotnet';
  if (net) return { kind: 'dotnet', tree: tree('dotnet', { view: 'types' }, 'name', { view: 'type' }, 'name', false, 'cs'), tabs: [V('Overview', 'dotnet'), V('Methods', 'dotnet', { view: 'methods', limit: 20000 }), V('References', 'dotnet', { view: 'references' }), V('P/Invoke', 'dotnet', { view: 'pinvoke' }), V('Interface', 'dotnet', { view: 'xaml', limit: 2000 }), V('Features', 'dotnet', { view: 'features' }), V('Resources', 'dotnet', { view: 'resources' }), V('Strings', 'dotnet', { view: 'strings', limit: 2000 })], native: x.isNative };
  if (x.isNative) return { kind: 'native', native: true, rust: x.data.includes('/rustc/') || x.data.includes('rust_panic'), go: x.data.includes('.gopclntab') || x.data.includes('Go build ID: "') || x.data.includes('__gopclntab') };
  switch (ty) {
    case 'class': case 'jar': case 'war': case 'aar': return { kind: 'java', tree: tree('java', { view: 'classes' }, null, { view: 'class' }, 'name', false, 'java'), tabs: [V('Overview', 'java'), V('Methods', 'java', { view: 'methods', limit: 20000 }), V('Strings', 'java', { view: 'strings', limit: 2000 }), V('Signature', 'java', { view: 'signature' }), V('Maven', 'java', { view: 'maven' })] };
    case 'apk': case 'aab': return { kind: 'android', tree: tree('android', { view: 'classes' }, 'class', { view: 'class' }, 'name', false, 'java'), tabs: [V('Overview', 'android'), V('Manifest', 'android', { view: 'manifest' }, { lang: 'xml' }), V('Signatures', 'android', { view: 'signature' }), V('Resources', 'android', { view: 'resources' }), V('Methods', 'android', { view: 'methods', limit: 20000 }), V('JNI', 'android', { view: 'jni' }), V('Files', 'android', { view: 'files', limit: 5000 }), V('Strings', 'android', { view: 'strings', limit: 2000 })] };
    case 'ipa': return { kind: 'ios', tree: tree('ios', { view: 'files', limit: 5000 }, 'file', { view: 'file' }, 'name'), tabs: [V('Overview', 'ios'), V('Info.plist', 'ios', { view: 'plist' }), V('Entitlements', 'ios', { view: 'entitlements' }), V('Privacy', 'ios', { view: 'privacy' }), V('URL', 'ios', { view: 'urls' }), V('Libraries', 'ios', { view: 'frameworks' }), V('Extensions', 'ios', { view: 'extensions' }), V('Classes', 'ios', { view: 'classes', limit: 5000 })] };
    case 'swf': return { kind: 'swf', tree: tree('swf', { view: 'classes', limit: 20000 }, 'class', { view: 'class' }, 'name', false, 'js'), tabs: [V('Overview', 'swf'), V('Tags', 'swf', { view: 'tags', limit: 5000 }), V('Actions', 'swf', { view: 'actions' }), V('Strings', 'swf', { view: 'strings', limit: 5000 }), V('Content', 'unpack', { limit: 5000 })] };
    case 'ppdb': return { kind: 'pdb', tree: tree('pdb', { view: 'functions', limit: 20000 }, 'token', { view: 'function' }, 'name'), tabs: [V('Overview', 'pdb'), V('Documents', 'pdb', { view: 'modules', limit: 5000 })] };
    case 'llvmbc': case 'llvmbcw': return { kind: 'llvm', tree: tree('llvm', { view: 'functions', limit: 20000 }, 'name', { view: 'function' }, 'name', false, 'c'), tabs: [V('Overview', 'llvm'), V('Globals', 'llvm', { view: 'globals', limit: 5000 }), V('Types', 'llvm', { view: 'types', limit: 5000 })] };
    case 'pdb': return { kind: 'pdb', tree: tree('pdb', { view: 'types' }, 'name', { view: 'type' }, 'name', false, 'c'), tabs: [V('Overview', 'pdb'), V('Functions', 'pdb', { view: 'functions', limit: 5000 }), V('Data', 'pdb', { view: 'data', limit: 5000 }), V('Modules', 'pdb', { view: 'modules', limit: 5000 })] };
    case 'dex': return { kind: 'android', tree: tree('android', { view: 'classes' }, 'class', { view: 'class' }, 'name', false, 'java'), tabs: [V('Overview', 'android'), V('Methods', 'android', { view: 'methods', limit: 20000 }), V('Strings', 'android', { view: 'strings', limit: 2000 })] };
    case 'pyc': return { kind: 'python', tabs: [V('Source', 'python', {}, { lang: 'py' }), V('Overview', 'python', { view: 'overview' }), V('Disassembly', 'python', { view: 'disassemble' }), V('Names', 'python', { view: 'names' })] };
    case 'wasm': return { kind: 'wasm', tree: tree('wasm', { view: 'functions' }, 'name', { view: 'decompile' }, 'name', true, 'c'), alt: { label: 'Rust', tool: 'rust_decompile', args: {}, param: 'func', lang: 'rust' }, tabs: [V('Overview', 'wasm'), V('Rust info', 'rust_info'), V('Imports', 'wasm', { view: 'imports', limit: 5000 }), V('Exports', 'wasm', { view: 'exports', limit: 5000 }), V('Data', 'wasm', { view: 'data' }), V('Strings', 'wasm', { view: 'strings', limit: 5000 })] };
    case 'hermes': return { kind: 'hermes', tree: tree('hermes', { view: 'functions' }, 'id', { view: 'decompile' }, 'name', true, 'js'), tabs: [V('Overview', 'hermes'), V('Strings', 'hermes', { view: 'strings', limit: 5000 })] };
    case 'dill': return { kind: 'dart', tree: tree('dart', { view: 'source', limit: 20000 }, 'file', { view: 'source' }, 'name', false, 'dart'), tabs: [V('Overview', 'dart'), V('Packages', 'dart', { view: 'packages', limit: 5000 }), V('Classes', 'dart', { view: 'classes', limit: 20000 }), V('Members', 'dart', { view: 'members', limit: 20000 }), V('Strings', 'dart', { view: 'strings', limit: 5000 })] };
    case 'v8cache': return { kind: 'v8cache', tabs: [V('Overview', 'v8cache'), V('Strings', 'v8cache', { view: 'strings', limit: 5000 })] };
    case 'lua': case 'luac': case 'luajit': return { kind: 'lua', tabs: [V('Source', 'lua', {}, { lang: 'lua' }), V('Disassembly', 'lua', { view: 'disassemble' }), V('Overview', 'lua', { view: 'overview' })] };
    case 'beam': return { kind: 'beam', tree: tree('beam', { view: 'functions' }, 'name', { view: 'source' }, 'name', false, 'erl'), tabs: [V('Overview', 'beam'), V('Source', 'beam', { view: 'source' }, { lang: 'erl' }), V('Abstract code', 'beam', { view: 'abstract' })] };
    case 'evm': return { kind: 'evm', tree: tree('evm', { view: 'functions' }, 'selector', { view: 'decompile' }, 'name', false, 'c'), tabs: [V('Overview', 'evm'), V('Pseudo-code', 'evm', { view: 'decompile' }, { lang: 'c' }), V('Disassembly', 'evm', { view: 'disassemble' })] };
    case 'il2cpp': return { kind: 'il2cpp', tree: tree('il2cpp', { view: 'classes' }, 'class', { view: 'class' }, 'name', false, 'cs'), tabs: [V('Overview', 'il2cpp'), V('Methods', 'il2cpp', { view: 'methods', limit: 20000 }), V('Strings', 'il2cpp', { view: 'strings', limit: 5000 })] };
    case 'js': case 'ts': return { kind: 'js', tree: tree('js', { view: 'modules' }, 'id', { view: 'module' }, 'name', false, 'js'), tabs: [V('Analysis', 'js'), V('Functions', 'js', { view: 'functions', limit: 5000 }), V('Graph', 'js', { view: 'graph', limit: 5000 }), V('Imports', 'js', { view: 'imports', limit: 5000 }), V('Exports', 'js', { view: 'exports', limit: 5000 }), V('Formatted', 'js', { view: 'beautify' }, { lang: 'js' }), V('Deobfuscated', 'js', { view: 'deobfuscate' }, { lang: 'js' })] };
    case 'sqlite': return { kind: 'sqlite', tree: tree('sqlite', {}, 'name', {}, 'table'), tabs: [V('Overview', 'sqlite')] };
    case 'pdf': return { kind: 'pdf', tabs: [V('Overview', 'pdf'), V('Objects', 'pdf', { view: 'objects', limit: 2000 }), V('Scripts', 'pdf', { view: 'scripts' }), V('Text', 'pdf', { view: 'text' })] };
    case 'eml': case 'mbox': case 'msg': case 'tnef': return { kind: 'mail', tree: tree('unpack', { action: 'list' }, 'path', { action: 'read' }, 'path'), tabs: [V('Message', 'decode'), V('Content', 'unpack', { limit: 5000 }), ...(ty === 'msg' ? [V('Streams', 'ole', { view: 'streams' })] : []), V('Identity', 'identify')] };
    case 'ole': case 'doc': case 'xls': case 'ppt': case 'docx': case 'xlsx': case 'pptx': return { kind: 'ole', tabs: [V('Overview', 'ole'), V('Macros', 'ole', { view: 'macros' }, { lang: 'vb' }), V('Streams', 'ole', { view: 'streams' })] };
    case 'pcap': case 'pcapng': return { kind: 'pcap', tree: tree('pcap', { view: 'flows' }, 'flow', { view: 'stream' }, 'flow'), tabs: [V('Overview', 'pcap'), V('Packets', 'pcap', { view: 'packets', limit: 2000 }), V('DNS', 'pcap', { view: 'dns' }), V('TLS', 'pcap', { view: 'tls' }), V('HTTP', 'pcap', { view: 'http' })] };
    case 'uefi': return { kind: 'uefi', tree: tree('uefi', { view: 'modules' }, 'name', { view: 'open' }, 'name'), tabs: [V('Overview', 'uefi'), V('NVRAM', 'uefi', { view: 'nvram', limit: 500 })] };
    case 'evtx': case 'lnk': case 'regf': case 'minidump': case 'ips': case 'crash': case 'mft': case 'jumplist': case 'recycle': return { kind: 'windows', tabs: [V('Content', 'windows_artifact')] };
    case 'tfrecord': return { kind: 'data', tabs: [V('Decoding', 'decode'), V('Identity', 'identify')] };
    case 'pickle': return { kind: 'model', tabs: [V('Content', 'decode'), V('Python source', 'model', { view: 'source' }, { lang: 'py' }), V('Arrays', 'model', { view: 'tensors', limit: 5000 }), V('Embedded code', 'model', { view: 'code' }, { lang: 'py' })] };
    case 'har': case 'mitm': case 'saz': case 'burp': case 'mhtml': case 'webarchive': case 'warc': case 'html': {
      const live = !!(x.slots?.get('site') as any)?.source?.startsWith('live'), W = (label: string, view: string, limit?: number) => V(label, 'website', { view, ...(limit ? { limit } : {}) });
      return { kind: 'web', ...(ty === 'html' ? {} : { tree: tree('unpack', { action: 'list' }, 'path', { action: 'read' }, 'path') }), tabs: [V('Overview', 'website'), W('Technologies', 'technologies'), W('Network calls', 'api', 5000), W('Scripts', 'scripts', 5000), W('Original sources', 'sources', 20000), W('Files', 'resources', 20000), W('Links', 'links', 5000), W('Headers', 'headers'), W('Robots and manifests', 'files'), ...(live ? [W('Certificate and DNS', 'certificate')] : []), ...(/^(?:har|mitm|saz)$/.test(ty) ? [V('Exchanges', 'har', { limit: 5000 })] : [])] };
    }
    case 'openapi': case 'graphql': case 'pwtrace': case 'qlog': return { kind: 'har', tabs: [V('Overview', 'har')] };
    case 'sourcemap': return { kind: 'js', tabs: [V('Original sources', 'js', { view: 'sourcemap', limit: 20000 })] };
    case 'baml': return { kind: 'data', tabs: [V('XAML', 'decode', {}, { lang: 'xml' }), V('Identity', 'identify')] };
    case 'bplist': case 'plist': case 'pem': case 'cbor': case 'javaser': case 'json': case 'xml': return { kind: 'data', tabs: [V('Decoding', 'decode'), V('Identity', 'identify')] };
    case 'spirv': return { kind: 'gpu', tabs: [V('Overview', 'gpu'), V('Source', 'gpu', { view: 'source' }, { lang: 'c' }), V('Disassembly', 'gpu', { view: 'code' })] };
    case 'dxbc': return { kind: 'gpu', tabs: [V('Overview', 'gpu'), V('Code', 'gpu', { view: 'code' }, { lang: 'c' })] };
    case 'metallib': case 'gpuobj': case 'fatbin': case 'ptx': return { kind: 'gpu', tabs: [V('Overview', 'gpu')] };
    case 'sigrok': case 'vcd': return { kind: 'signal', tabs: [V('Channels', 'signal')] };
    case 'nib': return { kind: 'apple', tabs: [V('Interface', 'apple_resources'), V('Objects', 'apple_resources', { view: 'objects', limit: 5000 })] };
    case 'bom': return { kind: 'apple', tabs: [V('Catalog', 'apple_resources', { limit: 5000 })] };
    case 'linux': return { kind: 'linux', tabs: [V('Overview', 'linux_kernel'), V('Symbols', 'linux_kernel', { view: 'symbols', limit: 5000 }), V('Configuration', 'linux_kernel', { view: 'config' }), V('Content', 'unpack', { limit: 5000 })] };
    case 'hap': case 'ohpkg': return { kind: 'harmony', tree: tree('unpack', { action: 'list' }, 'path', { action: 'read' }, 'path'), tabs: [V('Overview', 'harmony'), V('Content', 'unpack', { limit: 5000 })] };
    case 'abc': return { kind: 'harmony', tree: tree('harmony', { view: 'classes' }, 'class', { view: 'class' }, 'name'), tabs: [V('Overview', 'harmony'), V('Strings', 'harmony', { view: 'strings', limit: 5000 })] };
    case 'axml': return { kind: 'android', tabs: [V('XML', 'android', {}, { lang: 'xml' })] };
    case 'arsc': return { kind: 'android', tabs: [V('Resources', 'android', { limit: 5000 })] };
  }
  if (x.ident.category === 'model') return { kind: 'model', ...(/^(pt|keras|mlpackage|mlnet|dl4j|npz|mar)$/.test(ty) ? { tree: tree('unpack', { action: 'list' }, 'path', { action: 'read' }, 'path') } : {}), tabs: [V('Overview', 'model'), V('Layers', 'model', { view: 'layers', limit: 5000 }), V('Tensors', 'model', { view: 'tensors', limit: 5000 }), V('Embedded code', 'model', { view: 'code' }, { lang: 'py' }), ...(ty === 'pt' ? [V('Python source', 'model', { view: 'source' }, { lang: 'py' })] : [])] };
  if (['archive', 'filesystem', 'firmware'].includes(x.ident.category) || /^(asar|ipa|apks|hap|whl|nupkg|vsix|xpi|crx|epub|odf|msi|appx|saz|pck|aab)$/.test(ty)) return { kind: 'archive', tree: tree('unpack', { action: 'list' }, 'path', { action: 'read' }, 'path'), tabs: [V('Content', 'unpack', { limit: 5000 }), V('Embedded content', 'scan_embedded')] };
  return { kind: 'data', tabs: [V('Identity', 'identify'), V('Decoding', 'decode'), V('Embedded content', 'scan_embedded')] };
}

export function uiApi(reg: Registry, session: Session): Record<string, Handler> {
  const T = (q: any): Target => session.get(q.target || undefined);
  const info = (x: Target) => ({ ...identity(x), views: viewsFor(x), virtual: x.virtual });
  const fn = (x: Target, at: string) => x.func(at);
  return {
    targets: () => ({ current: session.current?.id, list: [...session.targets.values()].map((x) => ({ id: x.id, name: x.name, type: x.ident.type, desc: x.ident.desc, size: x.data.length, path: x.path, virtual: x.virtual })), known: session.db.targets().slice(0, 40).map((t) => ({ name: t.name, path: t.path, type: t.kind, size: t.size })) }),
    open: async (q, signal) => {
      if (/^https?:\/\//i.test(String(q.path ?? ''))) { await reg.call('open', { path: String(q.path) }, session, { signal, raw: true }); return info(session.current!); }
      const load = Object.fromEntries(Object.entries({ arch: q.arch, lang: q.lang, base: q.base !== undefined && q.base !== '' ? Number(q.base) : undefined, entry: q.entry !== undefined && q.entry !== '' ? Number(q.entry) : undefined }).filter(([, v]) => v !== undefined && v !== '')); return info(session.open(String(q.path ?? ''), load));
    },
    info: (q) => info(T(q)),
    close: (q) => ({ ok: session.close(T(q).id) }),
    functions: (q) => {
      const x = T(q), an = x.analysis, p = x.program, cov = an.coverage();
      let rust: any = null;
      try { const i = rustInfo(x); if (i.isRust) rust = i; } catch { /* without Rust */ }
      const ORI: Record<string, number> = { project: 1, 'dependency': 2, std: 3 };
      return { total: an.funcs.size, coverage: cov.percent, ms: Math.round(an.ms), rust: rust ? { rustc: rust.rustc, crates: rust.crates.length } : null, entry: p.entry !== undefined ? p.fmt(p.entry) : '', warnings: an.warnings, list: an.list.map((f) => { const nm = rust ? rustPath(x, f, rust) : an.display(f); return [p.fmt(f.addr), nm, f.size, (f.isImport ? 1 : 0) | (/^(sub|thunk_sub)_/.test(nm) ? 0 : 2), f.blocks.length, rust ? ORI[rust.funcs.get(f.addr)?.primary.origin ?? ''] ?? 0 : 0]; }) };
    },
    c: async (q, signal) => {
      const x = T(q), f = fn(x, q.at), p = x.program;
      if (f.isImport && f.thunk !== undefined) return { name: x.analysis.display(f), addr: p.fmt(f.addr), lines: [[null, `// forwards to ${x.analysis.nameOf(f.thunk)}`]], warnings: [] };
      const r = await x.decompiler.decompile(f.addr, { signal, timeoutMs: 120_000 });
      return { name: r.name, addr: p.fmt(f.addr), signature: r.signature, ms: r.ms, warnings: r.warnings, callees: r.callees.map((c) => [c.name, p.fmt(c.addr)]), lines: r.lines.map((l) => [l.addr !== undefined ? p.fmt(l.addr) : null, l.text]) };
    },
    rust: async (q, signal) => { const x = T(q), f = fn(x, q.at), r = await decompileRust(x, f, { signal, timeoutMs: 120_000 }); return { name: r.path, addr: x.program.fmt(f.addr), ok: r.ok, code: r.code, level: r.verdict?.level, warnings: r.warnings }; },
    asm: (q) => {
      const x = T(q), p = x.program, an = x.analysis, at = x.addr(q.at), f = an.funcs.get(at) ?? an.containing(at);
      const one = (b: { start: number; end: number; succ: number[] }) => ({ start: p.fmt(b.start), succ: b.succ.map((s) => p.fmt(s)), lines: disassemble(p, an, b.start, { end: b.end, thumb: an.isThumb(f?.addr ?? at), syntax: q.syntax || 'intel' }).map((l) => [p.fmt(l.addr), Buffer.from(l.bytes).toString('hex'), l.text, l.note]) });
      if (!f) return { name: p.fmt(at), addr: p.fmt(at), blocks: [{ start: p.fmt(at), succ: [], lines: disassemble(p, an, at, { count: 200 }).map((l) => [p.fmt(l.addr), Buffer.from(l.bytes).toString('hex'), l.text, l.note]) }] };
      return { name: an.display(f), addr: p.fmt(f.addr), size: f.size, unresolved: f.unresolved.map((u) => p.fmt(u)), blocks: f.blocks.slice().sort((a, b) => a.start - b.start).map(one) };
    },
    xrefs: (q) => {
      const x = T(q), p = x.program, an = x.analysis, at = x.addr(q.at), f = an.funcs.get(at);
      const all = an.xrefs.toRange(at), to = all.slice(0, 20000).map((r) => { const g = an.containing(r.from); return { at: p.fmt(r.from), fn: g ? an.display(g) : p.seg(r.from)?.name ?? '', fnAddr: g ? p.fmt(g.addr) : '', kind: XK_NAME[r.kind] }; });
      const from: any[] = [], seen = new Set<string>();
      if (f) for (const b of f.blocks) for (const r of an.xrefs.fromRange(b.start, b.end)) { if (r.kind === XK.COND || (r.kind === XK.JUMP && f.blocks.some((k) => k.start === r.to))) continue; const k = `${r.to}:${r.kind}`; if (seen.has(k)) continue; seen.add(k); if (from.length >= 20000) continue; const s = x.strings.at(r.to); from.push({ at: p.fmt(r.from), to: p.fmt(r.to), kind: XK_NAME[r.kind], name: p.importAt.get(r.to)?.name ?? (an.funcs.has(r.to) ? an.nameOf(r.to) : s ? JSON.stringify(cutText(s.str.text.slice(s.delta), 80)) : p.displayName(r.to) ?? ''), code: an.funcs.has(r.to) }); }
      return { at: p.fmt(at), name: f ? an.display(f) : p.displayName(at) ?? '', to, from, toTotal: all.length, fromTotal: seen.size };
    },
    strings: (q) => {
      const x = T(q), p = x.program, l = x.strings.list;
      return { list: l.slice(0, 60_000).map((s) => [p.fmt(s.addr), s.text.length > 400 ? s.text.slice(0, 400) + '…' : s.text, s.enc]), total: l.length };
    },
    table: (q) => {
      const x = T(q), p = x.program;
      if (q.what === 'imports') return { cols: ['address', 'name', 'library'], rows: p.imports.map((m) => [m.addr ? p.fmt(m.addr) : '', m.name || `#${m.ordinal}`, m.lib]) };
      if (q.what === 'exports') return { cols: ['address', 'name', 'forward'], rows: p.exports.map((m) => [m.addr ? p.fmt(m.addr) : '', m.name, m.forward ?? '']) };
      return { cols: ['start', 'name', 'end', 'size', 'permissions'], rows: p.segs.map((s) => [p.fmt(s.start), s.name, p.fmt(s.end), s.end - s.start, `${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'}`]) };
    },
    hex: (q) => {
      const x = T(q), len = Math.min(1 << 16, Number(q.len) || 4096);
      if (q.at && x.isNative && !/^file:/.test(q.at)) { const p = x.program, at = x.addr(q.at); const s = p.seg(at); if (!s) throw new InputError('Address not mapped.'); const b = p.read(at, Math.min(len, s.end - at)); return { base: p.fmt(at), va: true, start: p.fmt(s.start), end: p.fmt(s.end), hex: b ? Buffer.from(b).toString('hex') : '' }; }
      const off = Number(String(q.at ?? '0').replace(/^file:/, '')) || 0;
      return { base: '0x' + off.toString(16), va: false, size: x.data.length, hex: x.data.subarray(off, off + len).toString('hex') };
    },
    notes: (q) => { const x = T(q); return x.session.db.notes(x.sha256).map((n) => ({ kind: n.kind, at: x.isNative ? x.program.fmt(n.addr) : String(n.addr), key: n.key, value: n.value })); },
    evidence: () => session.db.listEvidence(undefined, 100).map((e) => ({ id: e.id, tool: e.tool, args: cutText(JSON.stringify(e.args), 160), summary: cutText(e.summary, 200), ts: e.ts })),
    resolve: (q) => { const x = T(q), p = x.program, at = x.addr(q.q), f = x.analysis.containing(at); return { at: p.fmt(at), fn: f ? p.fmt(f.addr) : '', name: f ? x.analysis.display(f) : p.displayName(at) ?? '', exec: p.isExec(at) }; },
    async callgraph(q) {
      const x = T(q), an = x.analysis, p = x.program, f = fn(x, q.at), depth = Math.min(6, Number(q.depth) || 2), callers = q.dir === 'callers', nodes = new Map<number, any>(), edges: [string, string][] = [];
      const next = (ad: number): number[] => (callers ? [...new Set(an.callers(ad).map((r) => an.containing(r.from)?.addr).filter((v): v is number => v !== undefined))] : [...new Set((an.funcs.get(ad)?.calls ?? []).map((k) => an.funcs.get(k.target)?.thunk ?? k.target))]);
      let layer = [f.addr], more = 0, d = 0;
      nodes.set(f.addr, { id: p.fmt(f.addr), name: an.nameOf(f.addr) });
      for (; d < depth && nodes.size < 160; d++) { const nl: number[] = []; for (const a of layer) { const nx = next(a); more += Math.max(0, nx.length - 40); for (const n of nx.slice(0, 40)) { if (!nodes.has(n)) { if (nodes.size >= 160) { more++; continue; } nodes.set(n, { id: p.fmt(n), name: an.nameOf(n), imp: p.importAt.has(n) || undefined }); nl.push(n); } edges.push(callers ? [p.fmt(n), p.fmt(a)] : [p.fmt(a), p.fmt(n)]); } } layer = nl; }
      const unexpanded = d < depth ? layer.length : 0;
      return { root: p.fmt(f.addr), nodes: [...nodes.values()], edges, more, unexpanded };
    },
  };
  void reg;
}
