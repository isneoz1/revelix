// Décompilateur Java de secours : bytecode JVM → Java structuré, pour toute méthode que Vineflower refuse.
import { JavaClass, javaType, splitDesc, type JMember } from './javaclass.ts';
import { structure, negate, type SBlock, type Term, type TryRegion } from './structure.ts';
import { escapeRegExp } from '../util/bin.ts';

interface Ex { e: string; p: number; t: string; imp: boolean; reads: Set<string>; nw?: number; cmp?: [Ex, Ex]; str?: boolean }
const short = (n: string) => n.replace(/\//g, '.').replace(/^.*\.(?=[^.]+$)/, '').replace(/\$/g, '.');
const tn = (d: string) => { const t = javaType(d), m = t.match(/^(.*?)((\[\])*)$/)!; return short(m[1]) + m[2]; };
const BIN: Record<string, [string, number]> = { add: ['+', 12], sub: ['-', 12], mul: ['*', 13], div: ['/', 13], rem: ['%', 13], and: ['&', 8], or: ['|', 6], xor: ['^', 7], shl: ['<<', 11], shr: ['>>', 11], ushr: ['>>>', 11] };
const CT: Record<string, string> = { i: 'int', l: 'long', f: 'float', d: 'double' };
const JSTR = (s: string) => JSON.stringify(s);

export function fallbackMethod(c: JavaClass, m: JMember, ind = '    '): string {
  const k = m.code;
  const d = splitDesc(m.desc), isStatic = !!(m.flags & 8);
  if (!k) return `${ind}${c.decl(m)};`;
  // Noms des variables
  const names = new Map<number, string>(), types = new Map<string, string>();
  let s = 0;
  if (!isStatic) names.set(s++, 'this');
  const params: string[] = [];
  d.params.forEach((t, i) => { const l = k.locals.find((x) => x.slot === s && x.start === 0); const n = l?.name ?? `param${i + 1}`; names.set(s, n); params.push(`${tn(t)} ${n}`); types.set(n, tn(t)); s += t === 'J' || t === 'D' ? 2 : 1; });
  const nParams = s;
  const local = (slot: number, pc: number): string => { if (slot < nParams) return names.get(slot) ?? `var${slot}`; const l = k.locals.find((x) => x.slot === slot && pc >= x.start - 3 && pc <= x.start + x.len); if (l) { if (!types.has(l.name)) types.set(l.name, tn(l.desc)); return l.name; } return `var${slot}`; };
  const ins = [...c.ins(m)], raw = c.b.subarray(k.off, k.off + k.len), at = new Map(ins.map((x, i) => [x.pc, i]));
  const i16 = (p: number) => raw.readInt16BE(p), i32 = (p: number) => raw.readInt32BE(p);
  const switchOf = (pc: number) => { const o = raw[pc]; let p = (pc + 4) & ~3; const def = pc + i32(p), cs: { v: number; to: number }[] = []; if (o === 0xaa) { const lo = i32(p + 4), hi = i32(p + 8); p += 12; for (let v = lo; v <= hi && cs.length < 65536; v++, p += 4) cs.push({ v, to: pc + i32(p) }); } else { const n = i32(p + 4); p += 8; for (let i = 0; i < n; i++, p += 8) cs.push({ v: i32(p), to: pc + i32(p + 4) }); } return { def, cs }; };
  const lead = new Set<number>([0]);
  ins.forEach((x, q) => { const nx = ins[q + 1]?.pc; if (x.target !== undefined) { lead.add(x.target); if (nx !== undefined) lead.add(nx); } else if (x.op === 'tableswitch' || x.op === 'lookupswitch') { const sw = switchOf(x.pc); lead.add(sw.def); sw.cs.forEach((z) => lead.add(z.to)); if (nx !== undefined) lead.add(nx); } else if (/^(.?return|athrow|ret)$/.test(x.op) && nx !== undefined) lead.add(nx); });
  for (const e of k.ex) { lead.add(e.start); if (e.end < k.len) lead.add(e.end); lead.add(e.handler); }
  const starts = [...lead].filter((x) => at.has(x)).sort((a, b) => a - b);
  const entry = new Map<number, Ex[]>();
  for (const e of k.ex) entry.set(e.handler, [{ e: 'ex', p: 20, t: e.type ? short(e.type) : 'Throwable', imp: false, reads: new Set(['ex']) }]);
  let nt = 0, nnew = 0;
  const temps = new Map<string, string>();
  const blocks = new Map<number, SBlock>();
  const atom = (e: string, t = 'Object', imp = false, reads?: Iterable<string>): Ex => ({ e, p: 20, t, imp, reads: new Set(reads ?? []) });
  const W = (x: Ex, p: number) => (x.p < p ? `(${x.e})` : x.e);
  const mix = (e: string, p: number, t: string, from: Ex[], imp = false): Ex => ({ e, p, t, imp: imp || from.some((x) => x.imp), reads: new Set(from.flatMap((x) => [...x.reads])) });
  const run = (bi: number) => {
    const start = starts[bi], end = starts[bi + 1] ?? k.len, out: string[] = [];
    let st: Ex[] = [...(entry.get(start) ?? [])];
    let term: Term = bi + 1 < starts.length ? { k: 'goto', to: end } : { k: 'end' };
    const pop = (): Ex => st.pop() ?? atom('pile');
    const popn = (n: number) => { const r: Ex[] = []; for (let i = 0; i < n; i++) r.unshift(pop()); return r; };
    const push = (x: Ex) => st.push(x);
    const isW = (x: Ex) => x.t === 'long' || x.t === 'double';
    const spill = (pred: (x: Ex) => boolean) => { let last = -1; st.forEach((x, i) => { if (pred(x) && x.nw === undefined) last = i; }); for (let i = 0; i <= last; i++) { const x = st[i]; if (x.nw !== undefined || (!x.imp && !pred(x))) continue; const n = `tmp${nt++}`; temps.set(n, x.t); out.push(`${n} = ${x.e};`); st[i] = atom(n, x.t, false, [n]); } };
    const effect = (text: string) => { spill((x) => x.imp); out.push(text); };
    const setVar = (n: string, v: Ex, t?: string) => { spill((x) => x.imp || x.reads.has(n)); if (!types.has(n)) types.set(n, t ?? v.t); if (v.e !== n) out.push(`${n} = ${v.e};`); };
    const saveStack = (next: number[]) => {
      if (!st.length) return;
      const names = st.map((x, i) => `pile${i}`);
      for (let i = 0; i < st.length; i++) { const x = st[i]; if (x.nw !== undefined) continue; if (x.e !== names[i]) { if (st.slice(i + 1).some((y) => y.reads.has(names[i]))) { const n = `tmp${nt++}`; temps.set(n, x.t); out.push(`${n} = ${x.e};`); } out.push(`${names[i]} = ${x.e};`); } temps.set(names[i], x.t); }
      const state = st.map((x, i) => (x.nw !== undefined ? x : atom(names[i], x.t, false, [names[i]])));
      for (const n of next) if (!entry.has(n)) entry.set(n, state);
    };
    const from = at.get(start)!, to = end >= k.len ? ins.length : at.get(end)!;
    for (let q = from; q < to; q++) {
      const x = ins[q], op = x.op;
      let r: RegExpMatchArray | null;
      if (op === 'nop') continue;
      if (op === 'aconst_null') push(atom('null', 'Object'));
      else if ((r = op.match(/^([ilfd])const_(m?\d)$/))) push(atom(r[2] === 'm1' ? '-1' : r[2] + (r[1] === 'l' ? 'L' : r[1] === 'f' ? '.0F' : r[1] === 'd' ? '.0' : ''), CT[r[1]]));
      else if (op === 'bipush' || op === 'sipush') push(atom(x.args, 'int'));
      else if (op.startsWith('ldc')) { const isS = x.str !== undefined; const cls = !isS && !/^(?:[-+]?[\d.]|NaN$|-?Infinity$)/.test(x.args); push(atom(cls ? `${short(x.args)}.class` : x.args, isS ? 'String' : cls ? 'Class' : /L$/.test(x.args) ? 'long' : /f$/.test(x.args) ? 'float' : /[.eE]/.test(x.args) || op === 'ldc2_w' ? 'double' : 'int')); }
      else if ((r = op.match(/^(?:wide )?([ilfda])load(?:_(\d))?$/)) ) { const sl = r[2] !== undefined ? Number(r[2]) : parseInt(x.args), n = local(sl, x.pc); push(atom(n, types.get(n) ?? (r[1] === 'a' ? (n === 'this' ? short(c.name) : 'Object') : CT[r[1]]), false, [n])); }
      else if ((r = op.match(/^(?:wide )?([ilfda])store(?:_(\d))?$/))) { const sl = r[2] !== undefined ? Number(r[2]) : parseInt(x.args), n = local(sl, x.pc + 1), v = pop(); if (v.nw !== undefined) { st.push(v); continue; } setVar(n, v, r[1] === 'a' || r[1] === 'i' ? undefined : CT[r[1]]); }
      else if (/^(wide )?iinc$/.test(op)) { const [a, b] = x.args.split(', '); const n = local(parseInt(a), x.pc), v = Number(b); spill((y) => y.reads.has(n)); out.push(v === 1 ? `${n}++;` : v === -1 ? `${n}--;` : v < 0 ? `${n} -= ${-v};` : `${n} += ${v};`); }
      else if ((r = op.match(/^([ilfdabcs])aload$/)) ) { const [a, i] = popn(2); push(mix(`${W(a, 18)}[${i.e}]`, 18, a.t.endsWith('[]') ? a.t.slice(0, -2) : r[1] === 'a' ? 'Object' : CT[r[1]] ?? 'int', [a, i], true)); }
      else if (/^[ilfdabcs]astore$/.test(op)) { const [a, i, v] = popn(3); const init = a.e.match(/^new (.+)\[\d+\]$/) ; void init; effect(`${W(a, 18)}[${i.e}] = ${v.e};`); }
      else if (op === 'pop' || op === 'pop2') { const v = pop(); if (v.imp && /\)$/.test(v.e)) effect(`${v.e};`); if (op === 'pop2' && !isW(v)) { const u = pop(); if (u.imp && /\)$/.test(u.e)) effect(`${u.e};`); } }
      else if (op === 'dup') { let v = pop(); if (v.nw === undefined && (v.imp || v.p < 20)) { const n = `tmp${nt++}`; temps.set(n, v.t); spill((y) => y.imp); out.push(`${n} = ${v.e};`); v = atom(n, v.t, false, [n]); } push(v); push({ ...v }); }
      else if (op.startsWith('dup') || op === 'swap') {
        spill(() => true);
        const v1 = pop();
        if (op === 'swap') { const v2 = pop(); push(v1); push(v2); }
        else if (op === 'dup_x1') { const v2 = pop(); push(v1); push(v2); push(v1); }
        else if (op === 'dup_x2') { const v2 = pop(); if (isW(v2)) { push(v1); push(v2); push(v1); } else { const v3 = pop(); push(v1); push(v3); push(v2); push(v1); } }
        else if (op === 'dup2') { if (isW(v1)) { push(v1); push(v1); } else { const v2 = pop(); push(v2); push(v1); push(v2); push(v1); } }
        else if (op === 'dup2_x1') { const v2 = pop(); if (isW(v1)) { push(v1); push(v2); push(v1); } else { const v3 = pop(); push(v2); push(v1); push(v3); push(v2); push(v1); } }
        else { const v2 = pop(); if (isW(v1)) { if (isW(v2)) { push(v1); push(v2); push(v1); } else { const v3 = pop(); push(v1); push(v3); push(v2); push(v1); } } else { const v3 = pop(); if (isW(v3)) { push(v2); push(v1); push(v3); push(v2); push(v1); } else { const v4 = pop(); push(v2); push(v1); push(v4); push(v3); push(v2); push(v1); } } }
      }
      else if ((r = op.match(/^([ilfd])neg$/))) { const v = pop(); push(mix(`-${W(v, 15)}`, 15, CT[r[1]], [v])); }
      else if ((r = op.match(/^([ilfd])(add|sub|mul|div|rem|and|or|xor|u?sh[lr])$/)) && BIN[r[2]]) { const [a, b] = popn(2), [sy, p] = BIN[r[2]]; if (r[2] === 'xor' && /^-1L?$/.test(b.e)) push(mix(`~${W(a, 15)}`, 15, CT[r[1]], [a])); else push(mix(`${W(a, p)} ${sy} ${W(b, p + 1)}`, p, CT[r[1]], [a, b], (r[2] === 'div' || r[2] === 'rem') && (r[1] === 'i' || r[1] === 'l'))); }
      else if ((r = op.match(/^([ilfd])2([ilfdbcs])$/))) { const v = pop(), t = ({ i: 'int', l: 'long', f: 'float', d: 'double', b: 'byte', c: 'char', s: 'short' } as any)[r[2]]; push(mix(`(${t})${W(v, 15)}`, 15, t, [v])); }
      else if (/^[lfd]cmp[lg]?$/.test(op)) { const [a, b] = popn(2); push({ ...mix(`${({ l: 'Long', f: 'Float', d: 'Double' } as any)[op[0]]}.compare(${a.e}, ${b.e})`, 20, 'int', [a, b]), cmp: [a, b] }); }
      else if ((r = op.match(/^if(_[ia]cmp)?(eq|ne|lt|ge|gt|le|null|nonnull)$/))) {
        const sy = ({ eq: '==', ne: '!=', lt: '<', ge: '>=', gt: '>', le: '<=', null: '==', nonnull: '!=' } as any)[r[2]];
        let cond: string;
        if (r[1]) { const [a, b] = popn(2); cond = `${W(a, 10)} ${sy} ${W(b, 10)}`; }
        else { const v = pop(); if (v.cmp) cond = `${W(v.cmp[0], 10)} ${sy} ${W(v.cmp[1], 10)}`; else if (r[2] === 'null' || r[2] === 'nonnull') cond = `${W(v, 10)} ${sy} null`; else if (v.t === 'boolean' || / (==|!=|<|>|<=|>=|instanceof|&&|\|\|) /.test(v.e)) cond = r[2] === 'ne' ? v.e : r[2] === 'eq' ? negate(v.e) : `${W(v, 10)} ${sy} 0`; else cond = `${W(v, 10)} ${sy} 0`; }
        spill((y) => y.imp);
        const nx = ins[q + 1]?.pc ?? k.len;
        saveStack([x.target!, nx]);
        term = { k: 'if', cond, then: x.target!, else: nx };
      }
      else if (op === 'goto' || op === 'goto_w') { saveStack([x.target!]); term = { k: 'goto', to: x.target! }; }
      else if (op === 'tableswitch' || op === 'lookupswitch') { const v = pop(), sw = switchOf(x.pc); spill((y) => y.imp); saveStack([sw.def, ...sw.cs.map((z) => z.to)]); const g = new Map<number, string[]>(); for (const z of sw.cs) if (z.to !== sw.def) g.set(z.to, [...(g.get(z.to) ?? []), String(z.v)]); term = { k: 'switch', expr: v.e, cases: [...g].map(([to2, labels]) => ({ labels, to: to2 })), def: sw.def }; }
      else if (/^[ilfda]?return$/.test(op)) { const v = op === 'return' ? null : pop(); spill((y) => y.imp); for (const y of st) if (y.imp && /\)$/.test(y.e)) out.push(`${y.e};`); let e = v?.e; if (v && d.ret === 'Z' && /^[01]$/.test(e!)) e = e === '1' ? 'true' : 'false'; out.push(v ? `return ${e};` : 'return;'); term = { k: 'end' }; st = []; }
      else if (op === 'athrow') { const v = pop(); spill((y) => y.imp); out.push(`throw ${v.e};`); term = { k: 'end' }; st = []; }
      else if (op === 'getstatic') { const f = x.ref!; push(atom(`${short(f.cls)}.${f.name}`, tn(f.desc), true)); }
      else if (op === 'putstatic') { const v = pop(), f = x.ref!; effect(`${short(f.cls)}.${f.name} = ${bool(v, f.desc)};`); }
      else if (op === 'getfield') { const o = pop(), f = x.ref!; push(mix(`${W(o, 18)}.${f.name}`, 18, tn(f.desc), [o], true)); }
      else if (op === 'putfield') { const [o, v] = popn(2), f = x.ref!; effect(`${W(o, 18)}.${f.name} = ${bool(v, f.desc)};`); }
      else if (/^invoke(virtual|special|static|interface)$/.test(op)) {
        const f = x.ref!, sg = splitDesc(f.desc), a = popn(sg.params.length), args = a.map((y, i) => bool(y, sg.params[i])).join(', '), ret = tn(sg.ret);
        if (op === 'invokestatic') { const e = mix(`${short(f.cls)}.${f.name}(${args})`, 20, ret, a, true); if (sg.ret === 'V') effect(`${e.e};`); else push(e); continue; }
        const o = pop();
        if (f.name === '<init>') {
          if (o.nw !== undefined) { const e = mix(`new ${short(f.cls)}(${args})`, 19, short(f.cls), a, true); let placed = false; for (let z = st.length - 1; z >= 0; z--) if (st[z].nw === o.nw) { st[z] = e; placed = true; break; } if (!placed) effect(`${e.e};`); } else effect(`${o.e === 'this' ? (f.cls === c.name ? 'this' : 'super') : `${o.e}.<init>`}(${args});`);
          continue;
        }
        const e = mix(`${op === 'invokespecial' && o.e === 'this' && f.cls !== c.name ? 'super' : W(o, 18)}.${f.name}(${args})`, 20, ret, [o, ...a], true);
        if (sg.ret === 'V') effect(`${e.e};`); else push(e);
      }
      else if (op === 'invokedynamic') {
        const g = x.args.match(/^#(\d+):([^(]+)(\(.*\)\S+)(?: via (.*))?$/s);
        const desc = g?.[3] ?? '()V', sg = splitDesc(desc), a = popn(sg.params.length);
        let e: string;
        const rec = x.args.match(/makeConcatWithConstants.*?\[("(?:[^"\\]|\\.)*")/s);
        if (rec) { let t = ''; try { t = JSON.parse(rec[1]); } catch { t = '\u0001'.repeat(a.length); } const parts: string[] = []; let buf = '', ai = 0; for (const ch of t) { if (ch === '\u0001') { if (buf) { parts.push(JSTR(buf)); buf = ''; } const y = a[ai++]; parts.push(y ? W(y, 13) : '?'); } else buf += ch; } if (buf) parts.push(JSTR(buf)); if (!parts[0]?.startsWith('"') && a[0]?.t !== 'String') parts.unshift('""'); e = parts.join(' + '); push({ ...mix(e, 12, 'String', a, true), str: true }); }
        else { const mh = [...x.args.matchAll(/(invokeStatic|invokeVirtual|invokeSpecial|newInvokeSpecial|invokeInterface) ([\w.$]+)\.([\w$<>]+)\(/g)][1] ?? null; e = mh ? `${a.length ? (mh[1] === 'invokeStatic' ? `${short(mh[2])}::${mh[3]}` : `${a[0].e}::${mh[3]}`) : `${short(mh[2])}::${mh[3] === '<init>' ? 'new' : mh[3]}`}${a.length > (mh[1] === 'invokeStatic' ? 0 : 1) ? ` /* captures : ${a.map((y) => y.e).join(', ')} */` : ''}` : `${g?.[2] ?? 'dynamic'}(${a.map((y) => y.e).join(', ')}) /* invokedynamic */`; push(mix(e, 14, tn(sg.ret), a, true)); }
      }
      else if (op === 'new') push({ ...atom(`new ${short(x.ref!.cls)}`, short(x.ref!.cls)), nw: nnew++ });
      else if (op === 'newarray') { const n = pop(); push(mix(`new ${x.args}[${n.e}]`, 19, `${x.args}[]`, [n], true)); }
      else if (op === 'anewarray') { const n = pop(), t = x.ref!.cls, ty = t[0] === '[' ? tn(t) : short(t), mm = ty.match(/^(.*?)((\[\])*)$/)!; push(mix(`new ${mm[1]}[${n.e}]${mm[2]}`, 19, `${ty}[]`, [n], true)); }
      else if (op === 'multianewarray') { const n = Number(x.args.split(', ').pop()), a = popn(n), ty = tn(x.ref!.cls), base = ty.replace(/(\[\])+$/, ''), dims = (ty.match(/\[\]/g) ?? []).length; push(mix(`new ${base}${a.map((y) => `[${y.e}]`).join('')}${'[]'.repeat(Math.max(0, dims - n))}`, 19, ty, a, true)); }
      else if (op === 'arraylength') { const a = pop(); push(mix(`${W(a, 18)}.length`, 18, 'int', [a])); }
      else if (op === 'checkcast') { const v = pop(), t = x.ref!.cls, ty = t[0] === '[' ? tn(t) : short(t); push(mix(`(${ty})${W(v, 15)}`, 15, ty, [v])); }
      else if (op === 'instanceof') { const v = pop(), t = x.ref!.cls; push(mix(`${W(v, 10)} instanceof ${t[0] === '[' ? tn(t) : short(t)}`, 10, 'boolean', [v])); }
      else if (op === 'monitorenter' || op === 'monitorexit') { const v = pop(); effect(`/* ${op === 'monitorenter' ? 'verrouille' : 'déverrouille'} */ ${op}(${v.e});`); }
      else out.push(`/* ${op} ${x.args} */`);
    }
    if (term.k === 'goto' && term.to === end && end < k.len) saveStack([end]); else if (term.k === 'goto') void 0;
    blocks.set(start, { id: start, stmts: out, term });
  };
  const bool = (v: Ex, desc: string) => (desc === 'Z' && /^[01]$/.test(v.e) ? (v.e === '1' ? 'true' : 'false') : desc === 'C' && /^\d+$/.test(v.e) && Number(v.e) >= 32 && Number(v.e) < 127 ? `'${String.fromCharCode(Number(v.e)).replace(/['\\]/g, '\\$&')}'` : v.e);
  for (let i = 0; i < starts.length; i++) run(i);
  const tries: TryRegion[] = [];
  const groups = new Map<string, typeof k.ex>();
  for (const e of k.ex) { if (e.handler >= e.start && e.handler < e.end) continue; const key = `${e.start}-${e.end}`; groups.set(key, [...(groups.get(key) ?? []), e]); }
  for (const g of [...groups.values()].sort((a, b) => (b[0].end - b[0].start) - (a[0].end - a[0].start))) tries.push({ start: g[0].start, blocks: new Set(starts.filter((x) => x >= g[0].start && x < g[0].end)), handlers: g.map((e) => ({ head: `catch (${e.type ? short(e.type) : 'Throwable /* finally */'} ex)`, block: e.handler })) });
  const body = structure(blocks, 0, tries, { labels: true }).filter((l) => !l.startsWith('\u0001'));
  if (/^\s*return;$/.test(body[body.length - 1] ?? '') && !/^\s/.test(body[body.length - 1])) body.pop();
  const text = body.join('\n'), used = (n: string) => new RegExp(`(?<![\\w.$])${escapeRegExp(n)}(?![\\w$])`).test(text);
  const pn = new Set([...names.values()]);
  const decl = [...types].filter(([n]) => !pn.has(n) && used(n)).map(([n, t]) => `${t} ${n};`).concat([...temps].filter(([n]) => used(n)).map(([n, t]) => `${t} ${n};`));
  const fl = c.decl(m).split(/ (?=\S+\()/)[0];
  const head = m.name === '<clinit>' ? 'static' : `${fl.replace(/\b(bridge|synthetic|varargs|strictfp)\b ?/g, '').replace(/[^\s]+$/, (z) => (m.name === '<init>' ? z : ''))}`.trim();
  const nm = m.name === '<init>' ? short(c.name).split('.').pop()! : m.name;
  const mods = ['public', 'private', 'protected', 'static', 'final', 'synchronized', 'native', 'abstract'].filter((z) => new RegExp(`\\b${z}\\b`).test(c.decl(m).split('(')[0])).join(' ');
  void head;
  const sig = m.name === '<clinit>' ? 'static' : `${mods}${mods ? ' ' : ''}${m.name === '<init>' ? '' : tn(d.ret) + ' '}${nm}(${params.join(', ')})${m.exceptions?.length ? ` throws ${m.exceptions.map(short).join(', ')}` : ''}`;
  return [`${ind}${sig} {`, ...decl.map((l) => `${ind}    ${l}`), ...body.map((l) => (/^L\d+:/.test(l) ? `${ind}${l}` : `${ind}    ${l}`)), `${ind}}`].join('\n');
}
/** Signature courte, pour retrouver une méthode dans le texte de Vineflower. */
export function shortSig(c: JavaClass, m: JMember): { name: string; params: string[] } { return { name: m.name === '<init>' ? short(c.name).split('.').pop()! : m.name, params: splitDesc(m.desc).params.map((p) => tn(p).split('.').pop()!) }; }
