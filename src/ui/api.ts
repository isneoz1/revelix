// Points d'accès JSON de l'interface web : listes compactes, code, graphes, octets.
import type { Registry } from '../core/registry.ts';
import type { Session, Target } from '../core/session.ts';
import { InputError } from '../core/schema.ts';
import { identity } from '../tools/def-session.ts';
import { disassemble } from '../native/disasm.ts';
import { XK, XK_NAME } from '../native/analyze.ts';
import { rustInfo, rustPath, decompileRust } from '../rust/decompile.ts';

type Handler = (q: any, signal: AbortSignal) => any;

/** Vues proposées selon le type de cible : arbre de gauche et onglets. */
export function viewsFor(x: Target): any {
  const ty = x.ident.type, V = (label: string, tool: string, args: any = {}, extra: any = {}) => ({ label, tool, args, ...extra });
  const tree = (tool: string, args: any, field: string | null, open: any, param: string, list = false, lang = '') => ({ tool, args, field, open, param, list, lang });
  const net = ty === 'dotnet';
  if (net) return { kind: 'dotnet', tree: tree('dotnet', { view: 'types' }, 'nom', { view: 'type' }, 'name', false, 'cs'), tabs: [V('Aperçu', 'dotnet'), V('Références', 'dotnet', { view: 'references' }), V('P/Invoke', 'dotnet', { view: 'pinvoke' }), V('Ressources', 'dotnet', { view: 'resources' }), V('Chaînes', 'dotnet', { view: 'strings', limit: 2000 })], native: x.isNative };
  if (x.isNative) return { kind: 'native', native: true, rust: x.data.includes('/rustc/') || x.data.includes('rust_panic'), go: x.data.includes('.gopclntab') || x.data.includes('Go build ID: "') || x.data.includes('__gopclntab') };
  switch (ty) {
    case 'class': case 'jar': case 'war': case 'aar': return { kind: 'java', tree: tree('java', { view: 'classes' }, null, { view: 'class' }, 'name', false, 'java'), tabs: [V('Aperçu', 'java'), V('Chaînes', 'java', { view: 'strings', limit: 2000 }), V('Signature', 'java', { view: 'signature' }), V('Maven', 'java', { view: 'maven' })] };
    case 'apk': case 'aab': return { kind: 'android', tree: tree('android', { view: 'classes' }, 'classe', { view: 'class' }, 'name', false, 'java'), tabs: [V('Aperçu', 'android'), V('Manifeste', 'android', { view: 'manifest' }, { lang: 'xml' }), V('Signatures', 'android', { view: 'signature' }), V('Ressources', 'android', { view: 'resources' }), V('JNI', 'android', { view: 'jni' }), V('Fichiers', 'android', { view: 'files', limit: 5000 }), V('Chaînes', 'android', { view: 'strings', limit: 2000 })] };
    case 'ipa': return { kind: 'ios', tree: tree('ios', { view: 'files', limit: 5000 }, 'fichier', { view: 'file' }, 'name'), tabs: [V('Aperçu', 'ios'), V('Info.plist', 'ios', { view: 'plist' }), V('Droits', 'ios', { view: 'entitlements' }), V('Confidentialité', 'ios', { view: 'privacy' }), V('URL', 'ios', { view: 'urls' }), V('Bibliothèques', 'ios', { view: 'frameworks' }), V('Extensions', 'ios', { view: 'extensions' }), V('Classes', 'ios', { view: 'classes', limit: 5000 })] };
    case 'swf': return { kind: 'swf', tree: tree('swf', { view: 'classes', limit: 20000 }, 'classe', { view: 'class' }, 'name', false, 'js'), tabs: [V('Aperçu', 'swf'), V('Balises', 'swf', { view: 'tags', limit: 5000 }), V('Actions', 'swf', { view: 'actions' }), V('Chaînes', 'swf', { view: 'strings', limit: 5000 }), V('Contenu', 'unpack', { limit: 5000 })] };
    case 'ppdb': return { kind: 'pdb', tree: tree('pdb', { view: 'functions', limit: 20000 }, 'jeton', { view: 'function' }, 'name'), tabs: [V('Aperçu', 'pdb'), V('Documents', 'pdb', { view: 'modules', limit: 5000 })] };
    case 'llvmbc': case 'llvmbcw': return { kind: 'llvm', tree: tree('llvm', { view: 'functions', limit: 20000 }, 'nom', { view: 'function' }, 'name', false, 'c'), tabs: [V('Aperçu', 'llvm'), V('Globales', 'llvm', { view: 'globals', limit: 5000 }), V('Types', 'llvm', { view: 'types', limit: 5000 })] };
    case 'pdb': return { kind: 'pdb', tree: tree('pdb', { view: 'types' }, 'nom', { view: 'type' }, 'name', false, 'c'), tabs: [V('Aperçu', 'pdb'), V('Fonctions', 'pdb', { view: 'functions', limit: 5000 }), V('Données', 'pdb', { view: 'data', limit: 5000 }), V('Modules', 'pdb', { view: 'modules', limit: 5000 })] };
    case 'dex': return { kind: 'android', tree: tree('android', { view: 'classes' }, 'classe', { view: 'class' }, 'name', false, 'java'), tabs: [V('Aperçu', 'android'), V('Chaînes', 'android', { view: 'strings', limit: 2000 })] };
    case 'pyc': return { kind: 'python', tabs: [V('Source', 'python', {}, { lang: 'py' }), V('Aperçu', 'python', { view: 'overview' }), V('Désassemblage', 'python', { view: 'disassemble' }), V('Noms', 'python', { view: 'names' })] };
    case 'wasm': return { kind: 'wasm', tree: tree('wasm', { view: 'functions' }, 'nom', { view: 'decompile' }, 'name', true, 'c'), alt: { label: 'Rust', tool: 'rust_decompile', args: {}, param: 'func', lang: 'rust' }, tabs: [V('Aperçu', 'wasm'), V('Infos Rust', 'rust_info'), V('Imports', 'wasm', { view: 'imports', limit: 5000 }), V('Exports', 'wasm', { view: 'exports', limit: 5000 }), V('Données', 'wasm', { view: 'data' }), V('Chaînes', 'wasm', { view: 'strings', limit: 5000 })] };
    case 'hermes': return { kind: 'hermes', tree: tree('hermes', { view: 'functions' }, 'id', { view: 'decompile' }, 'name', true, 'js'), tabs: [V('Aperçu', 'hermes'), V('Chaînes', 'hermes', { view: 'strings', limit: 5000 })] };
    case 'lua': case 'luac': case 'luajit': return { kind: 'lua', tabs: [V('Source', 'lua', {}, { lang: 'lua' }), V('Désassemblage', 'lua', { view: 'disassemble' }), V('Aperçu', 'lua', { view: 'overview' })] };
    case 'beam': return { kind: 'beam', tree: tree('beam', { view: 'functions' }, 'nom', { view: 'source' }, 'name', false, 'erl'), tabs: [V('Aperçu', 'beam'), V('Source', 'beam', { view: 'source' }, { lang: 'erl' }), V('Code abstrait', 'beam', { view: 'abstract' })] };
    case 'evm': return { kind: 'evm', tree: tree('evm', { view: 'functions' }, 'selecteur', { view: 'decompile' }, 'name', false, 'c'), tabs: [V('Aperçu', 'evm'), V('Pseudo-code', 'evm', { view: 'decompile' }, { lang: 'c' }), V('Désassemblage', 'evm', { view: 'disassemble' })] };
    case 'il2cpp': return { kind: 'il2cpp', tree: tree('il2cpp', { view: 'classes' }, 'classe', { view: 'class' }, 'name', false, 'cs'), tabs: [V('Aperçu', 'il2cpp'), V('Chaînes', 'il2cpp', { view: 'strings', limit: 5000 })] };
    case 'js': case 'ts': return { kind: 'js', tree: tree('js', { view: 'modules' }, 'id', { view: 'module' }, 'name', false, 'js'), tabs: [V('Analyse', 'js'), V('Fonctions', 'js', { view: 'functions', limit: 5000 }), V('Graphe', 'js', { view: 'graph', limit: 5000 }), V('Imports', 'js', { view: 'imports', limit: 5000 }), V('Exports', 'js', { view: 'exports', limit: 5000 }), V('Mis en forme', 'js', { view: 'beautify' }, { lang: 'js' }), V('Désobfusqué', 'js', { view: 'deobfuscate' }, { lang: 'js' })] };
    case 'sqlite': return { kind: 'sqlite', tree: tree('sqlite', {}, 'nom', {}, 'table'), tabs: [V('Aperçu', 'sqlite')] };
    case 'pdf': return { kind: 'pdf', tabs: [V('Aperçu', 'pdf'), V('Objets', 'pdf', { view: 'objects', limit: 2000 }), V('Scripts', 'pdf', { view: 'scripts' }), V('Texte', 'pdf', { view: 'text' })] };
    case 'ole': case 'doc': case 'xls': case 'ppt': case 'msg': case 'docx': case 'xlsx': case 'pptx': return { kind: 'ole', tabs: [V('Aperçu', 'ole'), V('Macros', 'ole', { view: 'macros' }, { lang: 'vb' }), V('Flux', 'ole', { view: 'streams' })] };
    case 'pcap': case 'pcapng': return { kind: 'pcap', tree: tree('pcap', { view: 'flows' }, 'flux', { view: 'stream' }, 'flow'), tabs: [V('Aperçu', 'pcap'), V('Paquets', 'pcap', { view: 'packets', limit: 2000 }), V('DNS', 'pcap', { view: 'dns' }), V('TLS', 'pcap', { view: 'tls' }), V('HTTP', 'pcap', { view: 'http' })] };
    case 'uefi': return { kind: 'uefi', tree: tree('uefi', { view: 'modules' }, 'nom', { view: 'open' }, 'name'), tabs: [V('Aperçu', 'uefi'), V('NVRAM', 'uefi', { view: 'nvram', limit: 500 })] };
    case 'evtx': case 'lnk': case 'regf': case 'minidump': case 'ips': case 'crash': return { kind: 'windows', tabs: [V('Contenu', 'windows_artifact')] };
    case 'gguf': case 'safetensors': case 'onnx': return { kind: 'model', tabs: [V('Aperçu', 'model'), V('Tenseurs', 'model', { view: 'tensors', limit: 5000 })] };
    case 'har': case 'openapi': case 'graphql': case 'pwtrace': case 'mitm': case 'qlog': case 'saz': return { kind: 'har', tabs: [V('Aperçu', 'har')] };
    case 'bplist': case 'plist': case 'pem': case 'cbor': case 'javaser': case 'pickle': case 'json': case 'xml': return { kind: 'data', tabs: [V('Décodage', 'decode'), V('Identité', 'identify')] };
    case 'spirv': return { kind: 'gpu', tabs: [V('Aperçu', 'gpu'), V('Source', 'gpu', { view: 'source' }, { lang: 'c' }), V('Désassemblage', 'gpu', { view: 'code' })] };
    case 'dxbc': return { kind: 'gpu', tabs: [V('Aperçu', 'gpu'), V('Code', 'gpu', { view: 'code' }, { lang: 'c' })] };
    case 'metallib': case 'gpuobj': case 'fatbin': case 'ptx': return { kind: 'gpu', tabs: [V('Aperçu', 'gpu')] };
    case 'sigrok': case 'vcd': return { kind: 'signal', tabs: [V('Voies', 'signal')] };
    case 'nib': return { kind: 'apple', tabs: [V('Interface', 'apple_resources'), V('Objets', 'apple_resources', { view: 'objects', limit: 5000 })] };
    case 'bom': return { kind: 'apple', tabs: [V('Catalogue', 'apple_resources', { limit: 5000 })] };
    case 'hap': return { kind: 'harmony', tree: tree('unpack', { action: 'list' }, 'chemin', { action: 'read' }, 'path'), tabs: [V('Aperçu', 'harmony'), V('Contenu', 'unpack', { limit: 5000 })] };
    case 'abc': return { kind: 'harmony', tree: tree('harmony', { view: 'classes' }, 'classe', { view: 'class' }, 'name'), tabs: [V('Aperçu', 'harmony'), V('Chaînes', 'harmony', { view: 'strings', limit: 5000 })] };
    case 'axml': return { kind: 'android', tabs: [V('XML', 'android', {}, { lang: 'xml' })] };
    case 'arsc': return { kind: 'android', tabs: [V('Ressources', 'android', { limit: 5000 })] };
  }
  if (['archive', 'filesystem', 'firmware'].includes(x.ident.category) || /^(asar|ipa|apks|hap|whl|nupkg|vsix|xpi|crx|epub|odf|msi|appx|pt|npz|saz|pck|aab)$/.test(ty)) return { kind: 'archive', tree: tree('unpack', { action: 'list' }, 'chemin', { action: 'read' }, 'path'), tabs: [V('Contenu', 'unpack', { limit: 5000 }), V('Contenus enfouis', 'scan_embedded')] };
  return { kind: 'data', tabs: [V('Identité', 'identify'), V('Décodage', 'decode'), V('Contenus enfouis', 'scan_embedded')] };
}

export function uiApi(reg: Registry, session: Session): Record<string, Handler> {
  const T = (q: any): Target => session.get(q.target || undefined);
  const info = (x: Target) => ({ ...identity(x), views: viewsFor(x), virtuel: x.virtual });
  const fn = (x: Target, at: string) => x.func(at);
  return {
    targets: () => ({ current: session.current?.id, list: [...session.targets.values()].map((x) => ({ id: x.id, name: x.name, type: x.ident.type, desc: x.ident.desc, size: x.data.length, path: x.path, virtual: x.virtual })), known: session.db.targets().slice(0, 40).map((t) => ({ name: t.name, path: t.path, type: t.kind, size: t.size })) }),
    open: (q) => { const load = Object.fromEntries(Object.entries({ arch: q.arch, lang: q.lang, base: q.base !== undefined && q.base !== '' ? Number(q.base) : undefined, entry: q.entry !== undefined && q.entry !== '' ? Number(q.entry) : undefined }).filter(([, v]) => v !== undefined && v !== '')); return info(session.open(String(q.path ?? ''), load)); },
    info: (q) => info(T(q)),
    close: (q) => ({ ok: session.close(T(q).id) }),
    functions: (q) => {
      const x = T(q), an = x.analysis, p = x.program, cov = an.coverage();
      let rust: any = null;
      try { const i = rustInfo(x); if (i.isRust) rust = i; } catch { /* sans Rust */ }
      const ORI: Record<string, number> = { projet: 1, 'dépendance': 2, std: 3 };
      return { total: an.funcs.size, coverage: cov.percent, ms: Math.round(an.ms), rust: rust ? { rustc: rust.rustc, crates: rust.crates.length } : null, entry: p.entry !== undefined ? p.fmt(p.entry) : '', warnings: an.warnings, list: an.list.map((f) => { const nm = rust ? rustPath(x, f, rust) : an.display(f); return [p.fmt(f.addr), nm, f.size, (f.isImport ? 1 : 0) | (/^(sub|thunk_sub)_/.test(nm) ? 0 : 2), f.blocks.length, rust ? ORI[rust.funcs.get(f.addr)?.primary.origin ?? ''] ?? 0 : 0]; }) };
    },
    c: async (q, signal) => {
      const x = T(q), f = fn(x, q.at), p = x.program;
      if (f.isImport && f.thunk !== undefined) return { name: x.analysis.display(f), addr: p.fmt(f.addr), lines: [[null, `// renvoi vers ${x.analysis.nameOf(f.thunk)}`]], warnings: [] };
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
      const to = an.xrefs.toRange(at).slice(0, 2000).map((r) => { const g = an.containing(r.from); return { at: p.fmt(r.from), fn: g ? an.display(g) : p.seg(r.from)?.name ?? '', fnAddr: g ? p.fmt(g.addr) : '', kind: XK_NAME[r.kind] }; });
      const from: any[] = [], seen = new Set<string>();
      if (f) for (const b of f.blocks) for (const r of an.xrefs.fromRange(b.start, b.end)) { if (r.kind === XK.COND || (r.kind === XK.JUMP && f.blocks.some((k) => k.start === r.to))) continue; const k = `${r.to}:${r.kind}`; if (seen.has(k) || from.length > 2000) continue; seen.add(k); const s = x.strings.at(r.to); from.push({ at: p.fmt(r.from), to: p.fmt(r.to), kind: XK_NAME[r.kind], name: p.importAt.get(r.to)?.name ?? (an.funcs.has(r.to) ? an.nameOf(r.to) : s ? JSON.stringify(s.str.text.slice(s.delta, s.delta + 80)) : p.displayName(r.to) ?? ''), code: an.funcs.has(r.to) }); }
      return { at: p.fmt(at), name: f ? an.display(f) : p.displayName(at) ?? '', to, from };
    },
    strings: (q) => {
      const x = T(q), p = x.program, l = x.strings.list;
      return { list: l.slice(0, 60_000).map((s) => [p.fmt(s.addr), s.text.length > 400 ? s.text.slice(0, 400) + '…' : s.text, s.enc]), total: l.length };
    },
    table: (q) => {
      const x = T(q), p = x.program;
      if (q.what === 'imports') return { cols: ['adresse', 'nom', 'bibliothèque'], rows: p.imports.map((m) => [m.addr ? p.fmt(m.addr) : '', m.name || `#${m.ordinal}`, m.lib]) };
      if (q.what === 'exports') return { cols: ['adresse', 'nom', 'renvoi'], rows: p.exports.map((m) => [m.addr ? p.fmt(m.addr) : '', m.name, m.forward ?? '']) };
      return { cols: ['début', 'nom', 'fin', 'taille', 'droits'], rows: p.segs.map((s) => [p.fmt(s.start), s.name, p.fmt(s.end), s.end - s.start, `${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'}`]) };
    },
    hex: (q) => {
      const x = T(q), len = Math.min(1 << 16, Number(q.len) || 4096);
      if (q.at && x.isNative && !/^file:/.test(q.at)) { const p = x.program, at = x.addr(q.at); const s = p.seg(at); if (!s) throw new InputError('Adresse non mappée.'); const b = p.read(at, Math.min(len, s.end - at)); return { base: p.fmt(at), va: true, start: p.fmt(s.start), end: p.fmt(s.end), hex: b ? Buffer.from(b).toString('hex') : '' }; }
      const off = Number(String(q.at ?? '0').replace(/^file:/, '')) || 0;
      return { base: '0x' + off.toString(16), va: false, size: x.data.length, hex: x.data.subarray(off, off + len).toString('hex') };
    },
    notes: (q) => { const x = T(q); return x.session.db.notes(x.sha256).map((n) => ({ kind: n.kind, at: x.isNative ? x.program.fmt(n.addr) : String(n.addr), key: n.key, value: n.value })); },
    evidence: () => session.db.listEvidence(undefined, 100).map((e) => ({ id: e.id, tool: e.tool, args: JSON.stringify(e.args).slice(0, 160), summary: e.summary.slice(0, 200), ts: e.ts })),
    resolve: (q) => { const x = T(q), p = x.program, at = x.addr(q.q), f = x.analysis.containing(at); return { at: p.fmt(at), fn: f ? p.fmt(f.addr) : '', name: f ? x.analysis.display(f) : p.displayName(at) ?? '', exec: p.isExec(at) }; },
    async callgraph(q) {
      const x = T(q), an = x.analysis, p = x.program, f = fn(x, q.at), depth = Math.min(6, Number(q.depth) || 2), callers = q.dir === 'callers', nodes = new Map<number, any>(), edges: [string, string][] = [];
      const next = (ad: number): number[] => (callers ? [...new Set(an.callers(ad).map((r) => an.containing(r.from)?.addr).filter((v): v is number => v !== undefined))] : [...new Set((an.funcs.get(ad)?.calls ?? []).map((k) => an.funcs.get(k.target)?.thunk ?? k.target))]);
      let layer = [f.addr];
      nodes.set(f.addr, { id: p.fmt(f.addr), name: an.nameOf(f.addr) });
      for (let d = 0; d < depth && nodes.size < 160; d++) { const nl: number[] = []; for (const a of layer) for (const n of next(a).slice(0, 40)) { if (!nodes.has(n)) { if (nodes.size >= 160) continue; nodes.set(n, { id: p.fmt(n), name: an.nameOf(n), imp: p.importAt.has(n) || undefined }); nl.push(n); } edges.push(callers ? [p.fmt(n), p.fmt(a)] : [p.fmt(a), p.fmt(n)]); } layer = nl; }
      return { root: p.fmt(f.addr), nodes: [...nodes.values()], edges };
    },
  };
  void reg;
}
