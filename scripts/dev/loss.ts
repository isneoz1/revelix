// Pertes : tout ce que le bytecode appelle, écrit ou cite doit se retrouver dans le texte décompilé.
import { readFileSync } from 'node:fs';
const P = new URL('../../src/', import.meta.url).href;
const [, , kind, max, ...files] = process.argv;
const { zip, openArchive } = await import(P + 'archive/archive.ts'), { identify } = await import(P + 'formats/identify.ts');
let n = 0, items = 0, lossy = 0; const ex: string[] = [], why = new Map<string, number>();
const check = (name: string, want: Iterable<[string, string]>, text: string, has: (k: string) => boolean = (k) => text.includes(k)) => { n++; const lost: string[] = [], seen = new Set<string>(); for (const [w, k] of want) { if (!k || seen.has(k)) continue; seen.add(k); items++; if (!has(k)) { lost.push(`${w} ${k.slice(0, 60)}`); why.set(w, (why.get(w) ?? 0) + 1); } } if (lost.length) { lossy++; if (ex.length < Number(max)) ex.push(`${name} : ${lost.slice(0, 4).join(' ; ')}`); } };
const q = (s: string) => JSON.stringify(s).slice(1, -1);
if (kind === 'java') {
  const { JavaClass } = await import(P + 'managed/javaclass.ts'), m: any = await import(P + 'managed/javafallback.ts');
  for (const f of files) for (const e of zip(readFileSync(f)).entries) {
    if (!e.path.endsWith('.class')) continue;
    const c = new JavaClass(e.read());
    for (const me of c.methods) { if (!me.code) continue; const t = String(m.fallbackMethod(c, me)); check(`${c.name}.${me.name}`, (function* (): Generator<[string, string]> { for (const i of c.ins(me)) { if (/^invoke(virtual|static|interface|special)/.test(i.op) && i.ref && !/^<(init|clinit)>$/.test(i.ref.name)) yield ['appel', i.ref.name]; else if (/^put(field|static)/.test(i.op) && i.ref) yield ['écriture', i.ref.name]; else if (i.op === 'invokedynamic') yield ['indy', i.ref?.name ?? '']; else if (i.op === 'new' && i.ref) yield ['new', i.ref.cls.split('/').pop()!.split('$').pop()!]; } })(), t); }
  }
} else if (kind === 'wasm') {
  const { Wasm } = await import(P + 'managed/wasm.ts');
  for (const f of files) { const w = new Wasm(readFileSync(f)); for (const fn of w.funcs) { if (fn.import) continue; const t = w.decompile(fn); check(`${f.split(/[\\/]/).pop()} ${fn.name}`, (function* (): Generator<[string, string]> { for (const i of w.body(fn)) { if (i.op === 'call' || i.op === 'return_call') { const g = w.funcs[i.imm[0]]; yield ['appel', g?.import ? g.import.name : g?.name ?? '']; } else if (i.op === 'global.set') { const g = w.globals[i.imm[0]]; yield ['globale', g?.name ?? g?.exported ?? `g${i.imm[0]}`]; } } })(), t); } }
} else if (kind === 'hermes') {
  const { Hermes } = await import(P + 'managed/hermes.ts');
  for (const f of files) { let b = readFileSync(f); if (b[0] === 0x50) b = zip(b).entries.find((x: any) => /index\.android\.bundle$/.test(x.path))!.read(); const h = new Hermes(b); for (const fn of h.funcs) { let t: string; try { t = h.decompile(fn); } catch { continue; } check(h.fname(fn.id), (function* (): Generator<[string, string]> { for (const i of h.ins(fn)) if (/^(Put(ById|NewOwn|OwnGetter)|TryPut|DelById)/.test(i.op.name)) for (const k of i.op.str) yield [i.op.name, q(h.strings[i.a[k]] ?? '')]; })(), t); } }
} else if (kind === 'beam') {
  const { Beam } = await import(P + 'managed/beam.ts');
  for (const f of files) { const b = readFileSync(f), id = identify(b, f), a = openArchive(b, id.type, f)!; const walk = (z: any) => { for (const e of z.entries) { if (/\.beam$/.test(e.path)) { let bm: any; try { bm = new Beam(e.read()); } catch { continue; } for (const fn of bm.funcs) { const t = bm.pseudo(fn); check(`${e.path.split('/').pop()} ${fn.name}/${fn.arity}`, (function* (): Generator<[string, string]> { for (const i of fn.code) if (/^call/.test(i.op)) for (const x of i.args) { const m = String(x).match(/^'?([a-z_]\w*[?!]?)'?:'?([a-zA-Z_]\w*[?!]?)'?\/\d+$/); if (m) yield ['appel', m[2]]; } })(), t); } } else if (/\.(tar|gz|zip)$/.test(e.path)) { const d = e.read(), q2 = openArchive(d, identify(d, e.path).type, e.path); if (q2) walk(q2); } } }; walk(a); }
} else if (kind === 'py') {
  const PY = await import(P + 'managed/pyc.ts'), PD = await import(P + 'managed/pydecompile.ts');
  for (const f of files) { const outer = zip(readFileSync(f)), inner = outer.entries.find((e: any) => /^python\d+\.zip$/.test(e.path))!; for (const e of zip(inner.read()).entries) { if (!e.path.endsWith('.pyc')) continue; let p: any, r: any; try { p = PY.parsePyc(e.read()); r = PD.decompilePyc(p); } catch { continue; } for (const { path, code } of PY.allCodes(p.code)) { check(`${e.path} ${path}`, (function* (): Generator<[string, string]> { for (const i of PY.disasm(code)) { if (/^(STORE_ATTR|LOAD_ATTR|LOAD_METHOD|LOAD_GLOBAL|IMPORT_NAME|IMPORT_FROM|STORE_NAME|STORE_GLOBAL|DELETE_ATTR)/.test(i.op) && typeof i.val === 'string') { const k = i.val.split('.').pop()!; if (/^__(module|qualname|doc|classdictcell|classdict|classcell|static_attributes|firstlineno|type_params|annotate.*|conditional_annotations)__$/.test(k)) continue; yield [i.op, k.replace(/^_[A-Za-z]\w*?(?=__\w)/, '')]; } } })(), r.source); } } }
}
console.log(kind, { fonctions: n, elements: items, avec_perte: lossy }, Object.fromEntries([...why].sort((a, b) => b[1] - a[1]).slice(0, 10))); console.log(ex.join('\n').slice(0, 2600));
