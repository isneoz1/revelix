// Navigation et suivi : contexte d'une adresse, détail d'une instruction, sites d'appel, parcours d'une fonctionnalité,
// flot de données, couverture d'exécution importée, avancement, import de preuves.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { type Func, XK } from '../native/analyze.ts';
import { shortName } from '../native/decompile.ts';
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { stringAt } from '../native/strings.ts';
import { disassemble, pcode } from '../native/disasm.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
/** Tout ce qui se sait d'une adresse. */
function context(x: Target, at: number): any {
  const p = x.program, an = x.analysis, s = p.seg(at), f = an.containing(at), sym = p.symsAt.get(at), imp = p.importAt.get(at), st = stringAt(p, at, 3), tgt = p.ptrs.get(at);
  const off = s && s.fileOff >= 0 && at - s.start < s.data.length ? s.fileOff + at - s.start : undefined;
  const near = f ? undefined : an.list.filter((g) => g.addr < at).pop();
  return {
    adresse: p.fmt(at), rva: at >= p.imageBase ? '0x' + (at - p.imageBase).toString(16) : undefined, fichier: off !== undefined ? '0x' + off.toString(16) : 'non présent dans le fichier', segment: s ? `${s.name} (${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'})` : 'hors mémoire',
    nature: imp ? `import ${imp.lib ? imp.lib + '!' : ''}${imp.name}` : f ? (f.addr === at ? 'début de fonction' : 'code') : st ? 'chaîne' : s?.x ? 'zone exécutable hors fonction' : 'donnée',
    fonction: f ? `${an.display(f)} + 0x${(at - f.addr).toString(16)}` : undefined, fonction_precedente: !f && near && s?.x ? `${an.display(near)} + 0x${(at - near.addr).toString(16)}` : undefined, nom: sym?.name, chaine: st?.text.slice(0, 200), pointe_vers: tgt !== undefined ? `${p.fmt(tgt)} ${p.displayName(tgt) ?? ''}`.trim() : undefined,
    instruction: f ? disassemble(p, an, at, { count: 1, thumb: an.isThumb(f.addr) })[0]?.text : undefined, references: an.xrefs.toRange(at).length,
    annotations: x.session.db.notes(x.sha256, undefined, at).map((n) => `${n.kind}${n.key ? ' ' + n.key : ''} : ${n.value}`),
  };
}
/** Objet analysé suivant ou précédent : fonction, symbole ou chaîne. */
function hop(x: Target, at: number, n: number): number {
  if (!n) return at;
  const l: number[] = x.slot('objets', () => [...new Set([...x.analysis.list.map((f) => f.addr), ...x.program.symsAt.keys(), ...x.strings.list.map((s) => s.addr)])].sort((p, q) => p - q));
  let i = l.findIndex((v) => (n > 0 ? v > at : v >= at));
  i = n > 0 ? (i < 0 ? l.length : i) + n - 1 : (i < 0 ? l.length : i) + n;
  if (i < 0 || i >= l.length) throw new InputError(`Aucun objet analysé ${n > 0 ? 'après' : 'avant'} cette adresse.`);
  return l[i];
}
let iced: any;
const loadIced = () => (iced ??= createRequire(import.meta.url)('iced-x86'));
function instruction(x: Target, at: number): any {
  const p = x.program, an = x.analysis, cpu = p.arch.cpu, f = an.containing(at), line = disassemble(p, an, at, { count: 1, thumb: an.isThumb(f?.addr ?? at) })[0];
  if (!line) throw new InputError(`Aucune instruction lisible à ${p.fmt(at)}.`);
  const out: any = { adresse: p.fmt(at), octets: Buffer.from(line.bytes).toString('hex'), texte: line.text, note: line.note || undefined };
  if (cpu === 'x64' || cpu === 'x86' || cpu === 'x16') {
    const I = loadIced(), d = new I.Decoder(cpu === 'x64' ? 64 : cpu === 'x86' ? 32 : 16, p.read(at, 15)!, I.DecoderOptions.None);
    d.ip = p.va(at);
    const i = d.decode(), fac = new I.InstructionInfoFactory(), info = fac.info(i), acc = (a: number) => ({ [I.OpAccess.Read]: 'lu', [I.OpAccess.Write]: 'écrit', [I.OpAccess.ReadWrite]: 'lu et écrit', [I.OpAccess.CondRead]: 'lu sous condition', [I.OpAccess.CondWrite]: 'écrit sous condition', [I.OpAccess.ReadCondWrite]: 'lu, écrit sous condition' } as any)[a] ?? '';
    const flags = (v: number) => Object.entries(I.RflagsBits).filter(([k, b]) => typeof b === 'number' && b && v & (b as number) && isNaN(Number(k))).map(([k]) => k);
    Object.assign(out, {
      mnemonique: I.Mnemonic[i.mnemonic], encodage: I.EncodingKind[i.encoding], jeu: [...i.cpuidFeatures()].map((c: number) => I.CpuidFeature[c]), flux: I.FlowControl[i.flowControl], privilegiee: i.isPrivileged,
      registres: info.usedRegisters().map((r: any) => `${I.Register[r.register]} ${acc(r.access)}`), memoire: info.usedMemory().map((m: any) => `${I.MemorySize[m.memorySize]} ${acc(m.access)}`),
      drapeaux_lus: flags(i.rflagsRead), drapeaux_modifies: flags(i.rflagsModified), pile: i.stackPointerIncrement || undefined, cible: i.nearBranchTarget ? '0x' + i.nearBranchTarget.toString(16) : undefined,
    });
    i.free(); d.free(); fac.free();
  } else {
    const s = Sleigh.get(p.arch.lang), ctx = s.context({ ...p.context, ...(an.isThumb(f?.addr ?? at) ? { TMode: 1 } : {}) }), l = s.lift(p.va(at), (a, n) => { const o = p.toOff(a); return o < 0 ? null : p.read(o, n); }, an.contexts?.get(at, ctx) ?? ctx), rd = new Set<string>(), wr = new Set<string>();
    for (const o of l.ops) { for (const v of o.in) { const n = s.regName(v); if (n) rd.add(n); } if (o.out) { const n = s.regName(o.out); if (n) wr.add(n); } }
    Object.assign(out, { registres_lus: [...rd], registres_ecrits: [...wr], memoire: { lectures: l.ops.filter((o) => o.op === OP.LOAD).length, ecritures: l.ops.filter((o) => o.op === OP.STORE).length }, emplacement_de_delai: l.delay || undefined });
  }
  out.pcode = pcode(p, at, { count: 1, thumb: an.isThumb(f?.addr ?? at), an }).split('\n').slice(1).map((s) => s.trim());
  return out;
}

/** Variables et leurs définitions, ligne par ligne, dans le pseudo-C. */
function dataflow(lines: string[], vars: Set<string>, start: string, forward: boolean): { line: number; text: string; why: string }[] {
  const ID = /[A-Za-z_]\w*/g, info = lines.map((s) => {
    const code = s.replace(/"(?:\\.|[^"\\])*"/g, '""').replace(/\/\*.*?\*\//g, ''), def = new Set<string>(), use = new Set<string>();
    const m = code.match(/^\s*(\*+\s*)?\(?\*?\s*([A-Za-z_]\w*)((?:\s*\[[^\]]*\]|->\w+|\.\w+)*)\)?\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)/);
    let rest = code;
    if (m && vars.has(m[2])) { def.add(m[2]); if (m[1] || m[3] || !/[^-+*/%&|^<>]=(?!=)/.test(m[0])) use.add(m[2]); rest = code.slice(m[0].length) + ' ' + (m[3] ?? ''); }
    for (const q of code.matchAll(/(?:\+\+|--)\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*(?:\+\+|--)/g)) { const v = q[1] ?? q[2]; if (vars.has(v)) { def.add(v); use.add(v); } }
    for (const q of code.matchAll(/&([A-Za-z_]\w*)/g)) if (vars.has(q[1]) && /\w\(/.test(code)) def.add(q[1]);
    for (const q of rest.matchAll(ID)) if (vars.has(q[0])) use.add(q[0]);
    return { def, use, decl: /^\s*[A-Za-z_][\w *]*\s\**[A-Za-z_]\w*(?:\s*\[[^\]]*\])?;\s*$/.test(code) };
  });
  const hot = new Set([start]), hit = new Map<number, string>();
  for (let pass = 0, n = -1; pass < 60 && n !== hot.size + hit.size; pass++) {
    n = hot.size + hit.size;
    info.forEach((q, i) => {
      if (q.decl) return;
      if (forward) { const u = [...q.use].find((v) => hot.has(v)); if (u) { hit.set(i, `utilise ${u}`); for (const v of q.def) hot.add(v); } else if ([...q.def].some((v) => v === start)) hit.set(i, `définit ${start}`); }
      else { const d = [...q.def].find((v) => hot.has(v)); if (d) { hit.set(i, `définit ${d}`); for (const v of q.use) hot.add(v); } }
    });
  }
  return [...hit].sort((a, b) => a[0] - b[0]).map(([line, why]) => ({ line: line + 1, text: lines[line].trim(), why }));
}
/** Couverture DynamoRIO / Frida (drcov), ou simple liste d'adresses. */
function readCoverage(x: Target, buf: Buffer): { addrs: [number, number][]; module: string } {
  const p = x.program, head = buf.toString('latin1', 0, 64);
  if (/^DRCOV VERSION/.test(head)) {
    const txt = buf.toString('latin1'), i = txt.indexOf('BB Table:'), n = Number(txt.slice(i).match(/BB Table:\s*(\d+)/)?.[1] ?? 0), nl = txt.indexOf('\n', i) + 1, mods = [...txt.slice(0, i).matchAll(/^\s*(\d+),(.*)$/gm)].map((m) => ({ id: Number(m[1]), path: m[2].split(',').pop()!.trim(), cols: m[2].split(',').map((s) => s.trim()) }));
    const want = x.name.toLowerCase(), mine = mods.filter((m) => m.path.toLowerCase().split(/[\\/]/).pop() === want);
    if (!mine.length) throw new InputError(`La trace ne contient pas « ${x.name} ». Modules : ${mods.map((m) => m.path.split(/[\\/]/).pop()).slice(0, 20).join(', ')}`);
    const ids = new Set(mine.map((m) => m.id)), addrs: [number, number][] = [];
    for (let k = 0, o = nl; k < n && o + 8 <= buf.length; k++, o += 8) if (ids.has(buf.readUInt16LE(o + 6))) addrs.push([p.imageBase + buf.readUInt32LE(o), buf.readUInt16LE(o + 4)]);
    return { addrs, module: mine[0].path };
  }
  const addrs: [number, number][] = [];
  for (const m of buf.toString('utf8').matchAll(/(?:[\w.-]+[+!])?(0x[0-9a-f]+|\b[0-9a-f]{6,16}\b)/gi)) { const raw = BigInt(m[1].startsWith('0x') ? m[1] : '0x' + m[1]); let a = p.toOff(raw); if (!p.mapped(a) && p.mapped(p.imageBase + Number(raw))) a = p.imageBase + Number(raw); if (p.mapped(a)) addrs.push([a, 1]); }
  return { addrs, module: 'liste d’adresses' };
}

/** Arguments d'un appel écrit en pseudo-C, à partir de la parenthèse ouvrante (chaînes et parenthèses respectées). */
export function callArgs(text: string, open: number): string[] | null {
  const out: string[] = [];
  let depth = 0, cur = '', q = '';
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (q) { cur += ch; if (ch === '\\') { cur += text[++i] ?? ''; continue; } if (ch === q) q = ''; continue; }
    if (ch === '"' || ch === "'") { q = ch; cur += ch; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { depth++; cur += ch; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { if (depth === 0) { if (cur.trim() || out.length) out.push(cur.trim()); return out; } depth--; cur += ch; continue; }
    if (ch === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  return null;
}

export const navTools: Tool[] = [
  { name: 'call_args', group: 'flow', title: 'Arguments des appels', core: true, slow: true, desc: 'Valeurs passées à chaque appel d’une fonction ou d’un import (chaînes, constantes, noms), lues dans le pseudo-C des appelants : ce que reçoivent GetProcAddress, dlsym, LoadLibrary, open, RegOpenKeyEx, CreateFile…', input: { target: TARGET, func: t.req('fonction ou import appelé'), filter: t.str('regex sur les arguments'), limit: t.int('fonctions appelantes décompilées', { def: 30, min: 1, max: 500 }), offset: t.int('décalage dans la liste des appelants', { def: 0, min: 0 }), timeout: t.int('secondes par fonction', { def: 120, min: 5, max: 900 }) },
    run: async (a, c) => {
      const x = c.target();
      if (!x.isNative) throw new InputError('call_args s’applique au code natif ; pour .NET, Java ou JavaScript, utiliser search_code sur le code décompilé.');
      const p = x.program, an = x.analysis, f = rx(a.filter), want = String(a.func), bare = (n: string) => n.replace(/^(__imp_|_imp__|j_|_+)/, '').replace(/@\d+$/, '').replace(/@plt$/, '');
      // Appelé : fonction, import (par nom, même décoré) et les relais qui y mènent (stubs PLT, thunks)
      const T = new Set<number>();
      try { T.add(x.addr(want)); } catch { /* nom d'import seulement */ }
      for (const m of p.imports) if (m.addr && (m.name === want || bare(m.name) === bare(want) || shortName(m.name) === want)) T.add(m.addr);
      for (const g of an.list) if (g.isImport && (g.name === want || bare(g.name) === bare(want))) T.add(g.addr);
      if (!T.size) throw new InputError(`Ni fonction ni import nommé « ${want} ». Voir functions ou inspect view=imports.`);
      for (let changed = true; changed;) { changed = false; for (const g of an.list) if (g.thunk !== undefined && T.has(g.thunk) && !T.has(g.addr)) { T.add(g.addr); changed = true; } }
      const sites = new Map<number, Set<number>>();
      for (const t0 of T) for (const r of an.xrefs.toRange(t0)) {
        if (r.kind !== XK.CALL && r.kind !== XK.JUMP) continue;
        const g = an.containing(r.from);
        if (!g || T.has(g.addr)) continue;
        if (!sites.has(g.addr)) sites.set(g.addr, new Set());
        sites.get(g.addr)!.add(r.from);
      }
      const names = new Set<string>();
      for (const t0 of T) { const n = an.nameOf(t0); for (const v of [n, shortName(n), bare(shortName(n))]) if (v && /^[\w$:~<>]+$/.test(v)) names.add(v); }
      const callers = [...sites.keys()].sort((m, n) => m - n), todo = callers.slice(a.offset, a.offset + a.limit);
      const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const re = new RegExp(`(?<![\\w$.>:])(?:${[...names].sort((m, n) => n.length - m.length).map(esc).join('|')})\\s*\\(`, 'g');
      const rows: any[] = [], seenStr = new Map<string, number>();
      let failed = 0;
      const done = await Promise.all(todo.map(async (g) => { try { return await x.decompiler.decompile(g, { signal: c.signal, timeoutMs: a.timeout * 1000 }); } catch { failed++; return null; } }));
      for (const r of done) {
        if (!r) continue;
        for (let i = 0; i < r.lines.length; i++) {
          let text = r.lines[i].text, k = i;
          if (!re.test(text)) { re.lastIndex = 0; continue; }
          re.lastIndex = 0;
          // Appel coupé sur plusieurs lignes : on rassemble jusqu'à la parenthèse fermante
          while (k + 1 < r.lines.length && k - i < 6 && callArgs(text, text.search(re) + (text.match(re)?.[0].length ?? 0)) === null) { k++; text += ' ' + r.lines[k].text.trim(); re.lastIndex = 0; }
          for (const m of text.matchAll(re)) {
            const args = callArgs(text, m.index! + m[0].length);
            if (!args) continue;
            const joined = args.join(', ');
            if (f && !f.test(joined)) continue;
            for (const s of joined.match(/[LuU]?"(?:[^"\\]|\\.)*"/g) ?? []) seenStr.set(s, (seenStr.get(s) ?? 0) + 1);
            const at = r.lines[i].addr ?? r.lines.slice(i, k + 1).find((l) => l.addr !== undefined)?.addr;
            rows.push({ site: at !== undefined ? p.fmt(at) : '', fonction: r.name, arguments: args, ligne: text.trim().length > 240 ? text.trim().slice(0, 237) + '…' : text.trim() });
          }
          i = k;
        }
      }
      const readAt = rows.map((r) => (r.site ? p.toOff(BigInt(r.site.replace(/^.*?0x/, '0x'))) : -1)), lost: string[] = [];
      for (const g of todo) for (const s0 of sites.get(g) ?? []) if (!readAt.some((v) => v >= s0 - 0x40 && v <= s0 + 0x10)) lost.push(p.fmt(s0));
      const limits: string[] = [];
      if (lost.length) limits.push(`${lost.length} site(s) sans appel lisible dans le pseudo-C (appel par pointeur, fusionné ou retiré) : ${lost.slice(0, 12).join(', ')}`);
      if (callers.length > todo.length) limits.push(`${callers.length} fonctions appelantes ; décompilées ${a.offset}–${a.offset + todo.length} (offset/limit)`);
      if (failed) limits.push(`${failed} appelant(s) non décompilé(s)`);
      const calls = [...sites.values()].reduce((s, v) => s + v.size, 0);
      return { data: { appele: [...names][0] ?? want, appelants: callers.length, sites: calls, appels_lus: rows.length, ...(seenStr.size ? { chaines: Object.fromEntries([...seenStr].sort((m, n) => n[1] - m[1]).slice(0, 60)) } : {}), appels: rows.length ? rows : 'aucun appel lisible dans le pseudo-C (appel par pointeur ?)' }, limits, next: ['decompile', 'xrefs', 'trace'] };
    } },
  { name: 'address', group: 'data', title: 'Contexte d’une adresse', core: true, desc: 'Tout sur une ou plusieurs adresses : VA, RVA, position dans le fichier, segment, fonction, nom, chaîne, pointeur, références, annotations ; signets de la cible sans argument.', input: { target: TARGET, at: t.strs('adresses, noms, file:0x400, rva:0x1000'), step: t.int('avance (+n) ou recule (-n) de n objets analysés (fonctions, noms, chaînes)', { def: 0 }) },
    run: (a, c) => { const x = c.target(), l = a.at ?? x.session.db.notes(x.sha256, 'bookmark').map((n: any) => x.program.fmt(n.addr)); return { data: l.length ? l.map((q: string) => context(x, hop(x, x.addr(q), a.step))) : 'aucun signet (annotate bookmark=…)' }; } },
  { name: 'instruction', group: 'native', title: 'Détail d’une instruction', desc: 'Une instruction en détail : octets, opérandes lus et écrits, drapeaux, jeu d’instructions requis, effet sur la pile, p-code.', input: { target: TARGET, at: t.req('adresse') }, run: (a, c) => { const x = c.target(); return { data: instruction(x, x.addr(a.at)) }; } },
  { name: 'calls', group: 'flow', title: 'Sites d’appel', desc: 'Tous les appels d’une fonction : cible directe, import, calculée par registre ; pour les appels indirects, candidats tirés des tables virtuelles et des tables de pointeurs.', input: { target: TARGET, func: t.req('fonction'), candidates: t.int('candidats par appel indirect', { def: 8 }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, f = x.func(a.func);
      const rows: any[] = f.calls.map((k) => ({ site: p.fmt(k.site), genre: k.tail ? 'saut terminal' : k.ind ? 'par registre (résolu)' : p.importAt.has(k.target) ? 'import' : 'direct', cible: an.nameOf(k.target), sans_retour: an.noreturn(k.target) || undefined }));
      const known = new Set(f.calls.map((k) => k.site));
      // Tables de pointeurs vers du code : suites d'au moins deux pointeurs consécutifs
      const tables = x.slot('fnptrs', () => { const ps = p.psize, l = [...p.ptrs].filter(([, v]) => an.funcs.has(v)).sort((m, n) => m[0] - n[0]), out: { at: number; fns: number[] }[] = []; for (const [k, v] of l) { const z = out[out.length - 1]; if (z && k === z.at + z.fns.length * ps) z.fns.push(v); else out.push({ at: k, fns: [v] }); } return out.filter((z) => z.fns.length > 1); });
      for (const s of f.icalls) {
        if (known.has(s)) continue;
        const l = disassemble(p, an, s, { count: 1, thumb: an.isThumb(f.addr) })[0], m = l?.text.match(/\+\s*(0x[0-9a-f]+|\d+)\s*\]|#(0x[0-9a-f]+)\]|,\s*(0x[0-9a-f]+)\(/i), off = m ? Number(m[1] ?? m[2] ?? m[3]) : 0, idx = off % p.psize === 0 ? off / p.psize : -1;
        const cand = m && idx >= 0 ? tables.filter((z: any) => z.fns.length > idx).map((z: any) => an.nameOf(z.fns[idx])) : [];
        rows.push({ site: p.fmt(s), genre: 'indirect', instruction: l?.text, emplacement: m ? `entrée ${idx}` : undefined, candidats: [...new Set(cand)].slice(0, a.candidates), total_candidats: new Set(cand).size || undefined });
      }
      for (const s of f.itails) rows.push({ site: p.fmt(s), genre: 'saut terminal indirect', instruction: disassemble(p, an, s, { count: 1, thumb: an.isThumb(f.addr) })[0]?.text });
      return { data: { fonction: an.display(f), appels: rows } };
    } },
  { name: 'trace', group: 'flow', title: 'Suivre une fonctionnalité', core: true, desc: 'Part d’un mot (texte affiché, nom, import, constante) et remonte : chaînes et symboles correspondants, fonctions qui les utilisent, appelants jusqu’aux points d’entrée et exports.', input: { target: TARGET, query: t.req('texte, regex, nom ou import'), depth: t.int('niveaux d’appelants', { def: 6, min: 1, max: 20 }), limit: t.int('fonctions au maximum', { def: 20 }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, re = rx(a.query)!, seeds = new Map<number, Set<string>>(), add = (f: Func | undefined, why: string) => { if (f) seeds.set(f.addr, (seeds.get(f.addr) ?? new Set()).add(why)); };
      for (const s of x.strings.list) if (re.test(s.text)) for (const r of an.xrefs.toRange(s.addr)) add(an.containing(r.from), `chaîne ${JSON.stringify(s.text.slice(0, 60))}`);
      for (const m of p.imports) if (re.test(m.name) && m.addr) for (const r of an.xrefs.toRange(m.addr)) add(an.containing(r.from), `import ${m.name}`);
      for (const f of an.list) { const d = an.display(f); if (re.test(d) && !f.isImport) add(f, 'nom de la fonction'); else if (f.isImport && re.test(d)) for (const r of an.callers(f.addr)) add(an.containing(r.from), `import ${d}`); }
      const exp = new Set(p.exports.map((e) => e.addr)), root = (f: Func) => f.addr === p.entry || exp.has(f.addr);
      const chains = [...seeds].slice(0, a.limit).map(([addr, why]) => {
        const f = an.funcs.get(addr)!, prev = new Map<number, number>([[addr, -1]]);
        let layer = [addr], end: number | undefined = root(f) ? addr : undefined;
        for (let d = 0; d < a.depth && layer.length && end === undefined; d++) { const next: number[] = []; for (const n of layer) for (const r of an.callers(n)) { const g = an.containing(r.from); if (!g || prev.has(g.addr)) continue; prev.set(g.addr, n); next.push(g.addr); if (root(g)) { end = g.addr; break; } } layer = next; }
        let path: number[] = [];
        for (let n = end ?? [...prev.keys()].pop()!; n !== -1 && n !== undefined; n = prev.get(n)!) path.push(n);
        return { fonction: `${an.display(f)} ${p.fmt(addr)}`, raison: [...why].slice(0, 4), chemin: path.map((n) => an.nameOf(n)).join(' → '), atteint: end !== undefined ? (end === p.entry ? 'point d’entrée' : 'export') : 'racine non atteinte', appelle: [...new Set(f.calls.map((k) => an.nameOf(k.target)))].slice(0, 10) };
      });
      return { data: chains.length ? chains : `Rien ne correspond à « ${a.query} ».`, limits: seeds.size > a.limit ? [`${seeds.size} fonctions concernées`] : [], next: ['decompile', 'callgraph', 'xrefs'] };
    } },
  { name: 'slice', group: 'flow', title: 'Flot de données', desc: 'Suit une variable ou un paramètre dans le pseudo-C d’une fonction : d’où vient sa valeur (backward) ou ce qu’elle influence (forward). Approximation textuelle, sans analyse d’alias.', input: { target: TARGET, func: t.req('fonction'), variable: t.str('variable ou paramètre (sinon : liste)'), direction: t.oneOf(['backward', 'forward'], 'sens', { def: 'backward' }) },
    run: async (a, c) => {
      const x = c.target(), f = x.func(a.func), r = await x.decompiler.decompile(f.addr, { signal: c.signal }), vars = new Set([...r.params, ...r.locals].map((v) => v.name));
      for (const l of r.lines) for (const m of l.text.matchAll(/\b(?:param_\d+|[a-z]{1,4}Var\d+|[a-z]*Stack_[0-9a-f]+|g_[0-9a-f]+|local_\w+)\b/g)) vars.add(m[0]);
      if (!a.variable) return { data: { fonction: r.name, parametres: r.params, variables: r.locals } };
      if (!vars.has(a.variable)) throw new InputError(`Variable inconnue : « ${a.variable} ». Présentes : ${[...vars].slice(0, 40).join(', ')}`);
      const l = dataflow(r.lines.map((q) => q.text), vars, a.variable, a.direction === 'forward');
      return { text: `// ${r.name} — ${a.direction === 'forward' ? 'ce que' : 'd’où vient'} ${a.variable}${a.direction === 'forward' ? ' influence' : ''}\n${l.map((q) => `${String(q.line).padStart(5)}  ${q.text}   // ${q.why}`).join('\n') || '// aucune ligne'}`, limits: ['suivi textuel : les alias de pointeurs ne sont pas résolus'] };
    } },
  { name: 'coverage', group: 'dynamic', title: 'Couverture d’exécution', desc: 'Importe une trace (drcov de DynamoRIO/Frida/Lighthouse, ou liste d’adresses) et montre fonctions et blocs exécutés ; différence entre deux traces.', input: { target: TARGET, path: t.req('fichier de trace'), minus: t.str('seconde trace à soustraire'), limit: t.int('fonctions', { def: 60 }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, load = (f: string) => readCoverage(x, c.session.readFile(f)), cov = load(a.path), hit = new Set<number>();
      const mark = (l: [number, number][], s: Set<number>) => { for (const [at] of l) { const f = an.containing(at); if (!f) continue; const b = f.blocks.find((q) => at >= q.start && at < q.end); if (b) s.add(b.start); } };
      mark(cov.addrs, hit);
      if (a.minus) { const o = new Set<number>(); mark(load(a.minus).addrs, o); for (const b of o) hit.delete(b); }
      const rows = an.list.map((f) => ({ f, n: f.blocks.filter((b) => hit.has(b.start)).length })).filter((q) => q.n).sort((m, n) => n.n - m.n), blocks = an.list.reduce((m, f) => m + f.blocks.length, 0);
      return { data: { module: cov.module, entrees: cov.addrs.length, fonctions: `${rows.length}/${an.funcs.size}`, blocs: `${hit.size}/${blocks}`, executees: rows.slice(0, a.limit).map(({ f, n }) => ({ fonction: an.display(f), adresse: p.fmt(f.addr), blocs: `${n}/${f.blocks.length}` })) }, limits: rows.length > a.limit ? [`${rows.length} fonctions exécutées`] : [] };
    } },
  { name: 'progress', group: 'knowledge', title: 'Avancement', desc: 'Où en est l’analyse de la cible : fonctions nommées, commentées, typées, preuves recueillies, questions ouvertes, plus grosses fonctions encore anonymes.', input: { target: TARGET, limit: t.int('fonctions proposées', { def: 15 }) },
    run: (a, c) => {
      const x = c.target(), db = c.session.db, notes = db.notes(x.sha256), by = (k: string) => notes.filter((n) => n.kind === k).length, q = db.unknowns(x.sha256), out: any = { annotations: { noms: by('name'), commentaires: by('comment'), prototypes: by('proto'), types: by('dtype'), signets: by('bookmark') }, preuves: db.listEvidence(x.sha256, 100000).length, questions: { ouvertes: q.filter((z) => z.status === 'ouverte').length, total: q.length } };
      if (x.isNative) { const an = x.analysis, own = an.list.filter((f) => !f.isImport), anon = own.filter((f) => /^(sub|thunk_sub)_/.test(f.name)); out.fonctions = { total: own.length, nommees: own.length - anon.length, anonymes: anon.length }; out.a_voir = anon.sort((m, n) => an.callers(n.addr).length * Math.sqrt(n.size) - an.callers(m.addr).length * Math.sqrt(m.size)).slice(0, a.limit).map((f) => ({ fonction: an.display(f), taille: f.size, appelants: an.callers(f.addr).length })); }
      return { data: out };
    } },
  { name: 'evidence_import', group: 'knowledge', title: 'Importer des preuves', writes: true, desc: 'Relit un lot JSON produit par evidence_export (même cible, reconnue par son empreinte) : annotations, questions et preuves.', input: { target: TARGET, path: t.req('fichier JSON') },
    run: (a, c) => {
      const x = c.target(), db = c.session.db;
      let j: any;
      try { j = JSON.parse(readFileSync(c.session.path(a.path), 'utf8')); } catch (e: any) { throw new InputError(`Lot illisible : ${e.message}`); }
      const sha = j.sha256 ?? j.cible?.sha256 ?? j.target?.sha256;
      if (sha && sha !== x.sha256) throw new InputError(`Ce lot concerne une autre cible (sha256 ${String(sha).slice(0, 16)}…).`);
      let notes = 0, ev = 0, qs = 0;
      const addr = (v: any) => (typeof v === 'number' ? v : x.isNative ? x.program.toOff(BigInt(String(v))) : Number(v) || 0);
      for (const n of j.annotations ?? j.notes ?? []) { db.setNote(x.sha256, n.kind ?? n.genre, addr(n.addr ?? n.adresse), n.key ?? n.cle ?? '', n.value ?? n.valeur); notes++; }
      for (const e of j.preuves ?? j.evidence ?? []) { db.addEvidence(x.sha256, e.tool ?? e.outil ?? 'import', e.args ?? {}, e.result ?? e.resultat ?? '', String(e.summary ?? e.resume ?? '').slice(0, 300)); ev++; }
      for (const q of j.questions ?? j.unknowns ?? []) { const id = db.addUnknown(x.sha256, q.question); if (q.status && q.status !== 'ouverte') db.updateUnknown(id, q.status, q.resolution, q.evidence); qs++; }
      x.invalidate();
      return { data: { annotations: notes, preuves: ev, questions: qs }, noEvidence: true };
    } },
];
