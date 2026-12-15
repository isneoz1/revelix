// Reliable Java decompilation: Vineflower, conversion variants, then the fallback decompiler method by method.
import { JavaClass, type JMember } from './javaclass.ts';
import { decompileJava } from './vineflower.ts';
import { fallbackMethod, shortSig } from './javafallback.ts';
import { cutText } from '../util/cut.ts';

/** What s.replace(/<.*>/s, '') gives, in linear time: from the first "<" to the last ">" after it. */
const dropGenerics = (s: string): string => { const a = s.indexOf('<'), b = s.lastIndexOf('>'); return a >= 0 && b > a ? s.slice(0, a) + s.slice(b + 1) : s; };

export interface JavaProvider {
  /** Bytes of a class (internal name); `variant` offers another conversion of some methods. */
  bytes(name: string, variant?: Map<string, number>): Uint8Array | null;
  /** Inner classes of a class. */
  inners(name: string): string[];
  variants: number;
}
export interface JavaResult { name: string; code: string; failed: { method: string; how: string }[]; messages: string[]; ms: number }
const BAD = /\$VF: Couldn't be decompiled/;

/** Spots the methods refused by Vineflower in its text. */
function failures(code: string): { start: number; end: number; header: string; name: string; params: number; types: string[]; bytecodes: number; indent: string }[] {
  const lines = code.split('\n'), out: ReturnType<typeof failures> = [];
  for (let i = 0; i < lines.length; i++) {
    if (!BAD.test(lines[i])) continue;
    let h = i - 1;
    while (h >= 0 && !/\{\s*$/.test(lines[h])) h--;
    if (h < 0) continue;
    const ind = lines[h].match(/^\s*/)![0];
    let e = i;
    while (e < lines.length && lines[e] !== `${ind}}`) e++;
    const head = lines[h].trim(), m = /\)[^()]*\{$/.test(head) ? head.match(/(?<![\w$<>])([\w$<>]+)\s*\((.*)\)[^()]*\{$/s) : null;
    const inner = m?.[2].trim() ?? '';
    const types: string[] = [];
    if (inner) { let d = 0, cur = ''; for (const ch of inner) { if (ch === '<' || ch === '(') d++; else if (ch === '>' || ch === ')') d--; if (ch === ',' && d === 0) { types.push(cur); cur = ''; } else cur += ch; } types.push(cur); }
    let n = 0;
    for (let q = i; q < e; q++) if (/^\s*\/\/ [0-9a-f]+: /.test(lines[q])) n++;
    out.push({ start: h, end: e, header: head, name: m?.[1] ?? (head === 'static {' ? '<clinit>' : ''), params: types.length, types: types.map((t) => dropGenerics(t.trim().replace(/^(@\S+\s+|final\s+)*/, '')).replace(/(?<!\s)\s+\S+$/, '').replace(/\.\.\.$/, '[]').split('.').pop()!), bytecodes: n, indent: ind });
  }
  return out;
}

export interface JavaOpts { timeoutMs?: number; signal?: AbortSignal; options?: Record<string, string>; alone?: boolean }
export async function decompileClass(name: string, p: JavaProvider, o: JavaOpts = {}): Promise<JavaResult> {
  const t0 = performance.now();
  const list = [name];
  if (!o.alone) for (let i = 0; i < list.length && list.length < 400; i++) for (const k of p.inners(list[i])) if (!list.includes(k)) list.push(k);
  const parsed = new Map<string, JavaClass>();
  const cls = (n: string) => { let c = parsed.get(n); if (!c) { const b = p.bytes(n); if (!b) return undefined; c = new JavaClass(b); parsed.set(n, c); } return c; };
  if (!cls(name)) throw new Error(`Class not found: ${name}`);
  let res: { code: Record<string, string>; messages: string[] };
  try { res = await decompileJava(list, (n) => p.bytes(n), o); } catch (e: any) { if (o.signal?.aborted) throw e; return { name, code: wholeFallback(cls(name)!, list.map((n) => cls(n)).filter((c): c is JavaClass => !!c), e.message), failed: [{ method: '(class)', how: `Vineflower: ${e.message}; fallback decompiler` }], messages: [e.message], ms: performance.now() - t0 }; }
  let code = res.code[name] ?? Object.values(res.code)[0] ?? '';
  const failed: { method: string; how: string }[] = [];
  if (!code.trim()) { failed.push({ method: '(class)', how: 'fallback decompiler' }); return { name, code: wholeFallback(cls(name)!, list.map((n) => cls(n)).filter((c): c is JavaClass => !!c), res.messages[0] ?? 'empty result'), failed, messages: res.messages, ms: performance.now() - t0 }; }
  // Whole class refused: each class separately, then the fallback decompiler.
  if (/^\/\/ \$VF: Couldn't be decompiled/m.test(code)) {
    if (o.alone || list.length === 1) return { name, code: wholeFallback(cls(name)!, [cls(name)!], 'internal error'), failed: [{ method: `(class ${name})`, how: 'fallback decompiler' }], messages: res.messages, ms: performance.now() - t0 };
    const parts: string[] = [], bads: { method: string; how: string }[] = [];
    for (const n of list) { const r = await decompileClass(n, p, { ...o, alone: true }); parts.push(parts.length ? r.code.replace(/^package [^;]+;\s*/, '').replace(/^import [^;]+;\s*/gm, '') : r.code); bads.push(...r.failed); }
    return { name, code: parts.join('\n\n'), failed: bads, messages: res.messages, ms: performance.now() - t0 };
  }
  const locate = (f: ReturnType<typeof failures>[0]): { c: JavaClass; m: JMember } | null => {
    const cand: { c: JavaClass; m: JMember; score: number }[] = [];
    for (const n of list) { const c = cls(n); if (!c) continue; for (const m of c.methods) { if (!m.code) continue; const s = m.name === '<clinit>' ? { name: '<clinit>', params: [] as string[] } : shortSig(c, m); if (s.name !== f.name && !(m.name === '<init>' && f.name === s.name)) continue; let sc = 0; if (s.params.length === f.params) sc += 4; else if (m.name !== '<init>') continue; s.params.forEach((t, i) => { if (t === f.types[i]) sc++; }); let k = 0; for (const _ of c.ins(m)) k++; if (k === f.bytecodes) sc += 6; cand.push({ c, m, score: sc }); } }
    cand.sort((a, b) => b.score - a.score);
    return cand[0] ?? null;
  };
  let bad = failures(code);
  // Other conversion variants (DEX only)
  for (let v = 1; v < p.variants && bad.length; v++) {
    const choose = new Map<string, number>();
    for (const f of bad) { const l = locate(f); if (l) choose.set(`${l.c.name}.${l.m.name}${l.m.desc}`, v); }
    if (!choose.size) break;
    try {
      const prev = variantMemo.get(p) ?? new Map<string, number>();
      for (const [k, q] of choose) prev.set(k, q);
      variantMemo.set(p, prev);
      const r2 = await decompileJava(list, (n) => p.bytes(n, prev), o);
      const c2 = r2.code[name] ?? '';
      const b2 = c2 ? failures(c2) : bad;
      if (c2 && b2.length < bad.length) { for (const f of bad) if (!b2.some((g) => g.header === f.header)) failed.push({ method: f.header.replace(/(?<!\s)\s*\{$/, ''), how: `converted by variant ${v}` }); code = c2; bad = b2; }
    } catch (e: any) { if (o.signal?.aborted) throw e; }
  }
  if (bad.length) {
    const lines = code.split('\n');
    for (const f of bad.reverse()) {
      const l = locate(f);
      let body: string, how = 'fallback decompiler';
      try { if (!l) throw new Error('method not found'); body = fallbackMethod(l.c, l.m, f.indent); const brace = body.indexOf('{'); if (brace >= 0) body = `${body.slice(0, brace + 1)} // rebuilt by the Opsis fallback decompiler${body.slice(brace + 1)}`; } catch (e: any) { how = `bytecode only (${e.message})`; if (!l) continue; body = `${f.indent}${f.header}\n${l.c.asm(l.m).split('\n').map((x) => `${f.indent}    // ${x}`).join('\n')}\n${f.indent}}`; }
      lines.splice(f.start, f.end - f.start + 1, ...body.split('\n'));
      failed.push({ method: f.header.replace(/(?<!\s)\s*\{$/, ''), how });
    }
    code = lines.join('\n');
  }
  // Last safety net: no method must remain untranslated
  if (BAD.test(code)) {
    if (!o.alone && list.length > 1) {
      const parts: string[] = [];
      for (const n of list) { const r = await decompileClass(n, p, { ...o, alone: true }); parts.push(parts.length ? r.code.replace(/^package [^;]+;\s*/, '').replace(/^import [^;]+;\s*/gm, '') : r.code); failed.push(...r.failed); }
      code = parts.join('\n\n');
    } else { code = wholeFallback(cls(name)!, [cls(name)!], 'method cannot be isolated'); failed.push({ method: `(class ${name})`, how: 'fallback decompiler' }); }
  }
  return { name, code, failed, messages: res.messages, ms: performance.now() - t0 };
}
const variantMemo = new WeakMap<JavaProvider, Map<string, number>>();

/** Whole class through the fallback decompiler. */
export function wholeFallback(c: JavaClass, all: JavaClass[], why: string): string {
  const one = (k: JavaClass, ind: string): string => {
    const body: string[] = [];
    for (const f of k.fields) body.push(`${ind}    ${k.decl(f).replace(/\b[\w.]+\.(\w+)/g, '$1')};`);
    for (const m of k.methods) { try { body.push('', fallbackMethod(k, m, ind + '    ')); } catch (e: any) { body.push('', `${ind}    // ${k.decl(m)}: ${e.message}`, ...k.asm(m).split('\n').map((l) => `${ind}    // ${l}`)); } }
    return `${ind}${k.summary()} {\n${body.join('\n')}\n${ind}}`;
  };
  const pkg = c.name.includes('/') ? `package ${c.name.slice(0, c.name.lastIndexOf('/')).replace(/\//g, '.')};\n\n` : '';
  return `${pkg}// Vineflower did not process this class (${cutText(why, 120)}): fallback decompiler.\n${all.map((k) => one(k, '')).join('\n\n')}`;
}
