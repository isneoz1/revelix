// Triage, YARA, rapport, schémas protobuf, traitements par lots et tâches de fond.
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { gunzipSync } from 'node:zlib';
import { join, relative } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Registry, Tool } from '../core/registry.ts';
import { TARGET, identity } from './def-session.ts';
import type { Job, Target } from '../core/session.ts';
import { render } from '../core/render.ts';
import { capabilities, attackSummary, findCompilers, findCrypto, findPackers, findSecrets } from '../native/triage.ts';
import { scanStrings, classify } from '../native/strings.ts';
import { hardening } from './def-native.ts';
import { rustInfo } from '../rust/decompile.ts';
import { autoDebug } from '../native/debuginfo.ts';
import { entropy, human } from '../util/bin.ts';
import { descriptors, protoSource } from '../formats/protodesc.ts';
import { GROUPS } from '../core/registry.ts';
import { writeNew } from '../util/write.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
let yx: any;
/** YARA-X embarqué (WebAssembly). */
function yara(): any { if (!yx) { const req = createRequire(import.meta.url), m = req('@virustotal/yara-x'); m.initSync({ module: readFileSync(req.resolve('@virustotal/yara-x').replace(/yara_x_js\.js$/, 'yara_x_js_bg.wasm')) }); yx = m; } return yx; }
export function yaraScan(rules: { name: string; text: string }[], data: Uint8Array, timeoutMs: number): { hits: any[]; warnings: string[] } {
  const y = yara(), c = new y.Compiler();
  for (const r of rules) { c.newNamespace(r.name.replace(/\W/g, '_') || 'defaut'); try { c.addSource(r.text); } catch (e: any) { throw new InputError(`Règle YARA invalide (${r.name}) : ${e.message ?? e}`); } }
  if (c.errors?.length) throw new InputError(`Règle YARA invalide : ${c.errors.slice(0, 3).join('\n')}`);
  const w = [...(c.warnings ?? [])], built = c.build(), s = built.scanner();
  s.setTimeoutMs(timeoutMs);
  s.setMaxMatchesPerPattern(64);
  const r = s.scan(data), list = r.matchingRules ?? r.matches ?? r.rules ?? [];
  const hits = list.map((m: any) => ({ regle: m.identifier ?? m.name ?? m.rule, espace: m.namespace, etiquettes: m.tags ?? [], meta: m.metadata ?? m.meta, motifs: (m.patterns ?? m.strings ?? []).flatMap((q: any) => (q.matches ?? []).slice(0, 8).map((z: any) => ({ motif: q.identifier ?? q.name, decalage: '0x' + Number(z.offset ?? z.range?.start ?? z[0] ?? 0).toString(16), longueur: Number(z.length ?? ((z.range?.end ?? 0) - (z.range?.start ?? 0))) }))).slice(0, 60) }));
  s.free?.();
  return { hits, warnings: w };
}
function walk(dir: string, out: string[], max: number, depth = 0) { if (depth > 16) return; for (const n of readdirSync(dir)) { if (out.length >= max) return; const f = join(dir, n); let st; try { st = statSync(f); } catch { continue; } if (st.isDirectory()) walk(f, out, max, depth + 1); else out.push(f); } }
const texts = (x: Target): { text: string; where: string }[] => (x.isNative ? x.strings.list.map((s) => ({ text: s.text, where: x.program.fmt(s.addr) })) : scanStrings(x.data, { min: 5 }).map((s) => ({ text: s.text, where: '0x' + s.off.toString(16) })));

async function buildReport(x: Target, c: Ctx, reg: Registry): Promise<any> {
  const r: any = { identite: { ...identity(x), ...x.hashes, entropie: entropy(x.data.subarray(0, 32 << 20)) } }, step = async (k: string, f: () => any) => { c.progress(Object.keys(r).length, 16, k); try { const v = await f(); if (v !== undefined && v !== null && !(Array.isArray(v) && !v.length)) r[k] = v; } catch (e: any) { r[k] = `indisponible : ${e.message}`; } };
  const over: Record<string, [string, any]> = { dotnet: ['dotnet', {}], jar: ['java', {}], war: ['java', {}], class: ['java', {}], apk: ['android', {}], dex: ['android', {}], wasm: ['wasm', {}], pyc: ['python', { view: 'overview' }], hermes: ['hermes', {}], beam: ['beam', {}], pdf: ['pdf', {}], pcap: ['pcap', {}], sqlite: ['sqlite', {}], ipa: ['ios', {}], il2cpp: ['il2cpp', {}], gguf: ['model', {}], safetensors: ['model', {}], onnx: ['model', {}], js: ['js', {}], uefi: ['uefi', {}], evm: ['evm', {}], spirv: ['gpu', {}], dxbc: ['gpu', {}], metallib: ['gpu', {}], gpuobj: ['gpu', {}], fatbin: ['gpu', {}], ptx: ['gpu', {}], sigrok: ['signal', {}], vcd: ['signal', {}], nib: ['apple_resources', {}], bom: ['apple_resources', { limit: 100 }], hap: ['harmony', {}], abc: ['harmony', {}] };
  if (over[x.ident.type]) await step('vue_d_ensemble', async () => (await reg.call(over[x.ident.type][0], { target: x.id, ...over[x.ident.type][1] }, c.session, { signal: c.signal, raw: true })).out.data);
  if (x.isNative) {
    const p = x.program;
    await step('structure', async () => (await reg.call('inspect', { target: x.id }, c.session, { raw: true })).out.data);
    await step('sections', () => p.segs.filter((s) => s.name !== 'HEADER').map((s) => ({ nom: s.name, debut: p.fmt(s.start), taille: s.end - s.start, droits: `${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'}`, entropie: Math.round(entropy(s.data.subarray(0, 4 << 20)) * 100) / 100 })).slice(0, 60));
    await step('protections', () => hardening(x));
    await step('compilateurs', () => findCompilers(x));
    await step('empaqueteurs', () => findPackers(x));
    await step('symboles_de_debogage', () => autoDebug(x, p).notes);
    await step('analyse', () => { const an = x.analysis, cov = an.coverage(); return { fonctions: an.funcs.size, nommees: an.list.filter((f) => !/^(sub|thunk_sub)_/.test(f.name)).length, code_couvert: `${cov.percent.toFixed(1)} %`, duree_ms: Math.round(an.ms), plus_grosses: an.list.slice().sort((a, b) => b.size - a.size).slice(0, 10).map((f) => `${an.display(f)} ${p.fmt(f.addr)} (${f.size} octets)`), plus_appelees: an.list.filter((f) => !f.isImport).map((f) => ({ f, n: an.callers(f.addr).length })).sort((a, b) => b.n - a.n).slice(0, 10).map((q) => `${an.display(q.f)} (${q.n} appels)`) }; });
    await step('rust', () => { const i = rustInfo(x); return i.isRust ? { rustc: i.rustc, commit: i.commit, crates: i.crates.map((k) => `${k.name} ${k.version ?? ''}`.trim()) } : undefined; });
    await step('capacites', () => capabilities(x));
    await step('techniques_attack', () => (Array.isArray(r.capacites) ? attackSummary(r.capacites) : undefined));
    await step('cryptographie', () => findCrypto(x).map((h) => ({ constante: h.name, famille: h.family, adresse: h.addr >= 0 ? p.fmt(h.addr) : '0x' + h.off.toString(16), fonctions: h.funcs.slice(0, 4) })).slice(0, 80));
    await step('imports_par_bibliotheque', () => { const m = new Map<string, number>(); for (const i of p.imports) m.set(i.lib || '?', (m.get(i.lib || '?') ?? 0) + 1); return [...m].sort((a, b) => b[1] - a[1]).slice(0, 40).map(([k, v]) => ({ bibliotheque: k, fonctions: v })); });
    await step('exports', () => p.exports.slice(0, 60).map((e) => e.name));
  }
  await step('chaines_notables', () => { const by: Record<string, string[]> = {}; for (const s of texts(x)) { for (const k of classify(s.text)) { if (!/^(url|ip|email|path|registry|domain|guid|command|key)$/.test(k)) continue; const l = (by[k] ??= []); if (l.length < 25 && !l.includes(s.text)) l.push(s.text.slice(0, 160)); } } return by; });
  await step('secrets', () => findSecrets(texts(x)));
  await step('annotations', () => c.session.db.notes(x.sha256).slice(0, 200).map((n) => ({ genre: n.kind, adresse: x.isNative ? x.program.fmt(n.addr) : n.addr, valeur: `${n.key} ${n.value}`.trim().slice(0, 160) })));
  await step('questions_ouvertes', () => c.session.db.unknowns(x.sha256).map((u) => ({ etat: u.status, question: u.question, reponse: u.resolution ?? '' })));
  return r;
}
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const title = (k: string) => k.replace(/_/g, ' ').replace(/^./, (q) => q.toUpperCase());
function markdown(x: Target, r: any): string { return `# Rapport : ${x.name}\n\nGénéré par Revelix le ${new Date().toISOString().slice(0, 19).replace('T', ' ')}. Analyse statique : la cible n’a pas été exécutée.\n\n${Object.entries(r).map(([k, v]) => `## ${title(k)}\n\n${table(v)}`).join('\n\n')}\n`; }
function table(v: any): string { if (Array.isArray(v) && v.length && v.every((o) => o && typeof o === 'object' && !Array.isArray(o))) { const ks = [...new Set(v.flatMap((o) => Object.keys(o)))], cell = (q: any) => (Array.isArray(q) ? q.join(', ') : q === undefined || q === null ? '' : typeof q === 'object' ? JSON.stringify(q) : String(q)).replace(/\|/g, '\\|').replace(/\r?\n/g, ' '); return `| ${ks.join(' | ')} |\n|${ks.map(() => '---').join('|')}|\n${v.map((o) => `| ${ks.map((k) => cell(o[k])).join(' | ')} |`).join('\n')}`; } return '```\n' + render(v).replace(/```/g, "'''") + '\n```'; }
function html(x: Target, r: any): string {
  const cell = (q: any): string => (q === undefined || q === null ? '' : Array.isArray(q) ? (q.every((z) => typeof z !== 'object') ? esc(q.join(', ')) : q.map(cell).join('<br>')) : typeof q === 'object' ? `<table>${Object.entries(q).map(([k, v]) => `<tr><th>${esc(title(k))}</th><td>${cell(v)}</td></tr>`).join('')}</table>` : typeof q === 'boolean' ? (q ? 'oui' : 'non') : esc(String(q)));
  const block = (v: any): string => { if (Array.isArray(v) && v.length && v.every((o) => o && typeof o === 'object' && !Array.isArray(o))) { const ks = [...new Set(v.flatMap((o) => Object.keys(o)))]; return `<div class="s"><table><thead><tr>${ks.map((k) => `<th>${esc(title(k))}</th>`).join('')}</tr></thead><tbody>${v.map((o) => `<tr>${ks.map((k) => `<td>${cell(o[k])}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`; } return `<div class="s">${cell(v)}</div>`; };
  return `<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Rapport ${esc(x.name)}</title><style>:root{color-scheme:light dark;--a:#b9501b}body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;max-width:1200px;margin:0 auto;padding:24px}h1{margin-bottom:4px}h2{border-bottom:2px solid var(--a);padding-bottom:4px;margin-top:32px}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:4px 10px 4px 0;border-bottom:1px solid #8884;overflow-wrap:anywhere}th{white-space:nowrap;color:#888}td{font-family:Consolas,monospace;font-size:13px}.s{overflow-x:auto}nav a{margin-right:12px;color:var(--a)}</style></head><body><h1>${esc(x.name)}</h1><p>${esc(x.ident.desc)} — ${human(x.data.length)} — généré par Revelix le ${new Date().toISOString().slice(0, 10)}. Analyse statique, sans exécution.</p><nav>${Object.keys(r).map((k) => `<a href="#${k}">${esc(title(k))}</a>`).join('')}</nav>${Object.entries(r).map(([k, v]) => `<h2 id="${k}">${esc(title(k))}</h2>${block(v)}`).join('')}</body></html>`;
}

export const triageTools = (reg: Registry): Tool[] => [
  {
    name: 'yara', group: 'triage', title: 'YARA', core: true, desc: 'Analyse avec des règles YARA (moteur YARA-X embarqué) : règles en texte, fichier ou dossier ; sur la cible ou sur tous les fichiers d’un dossier.',
    input: { target: TARGET, rules: t.str('règles YARA'), file: t.str('fichier ou dossier de règles (.yar, .yara)'), path: t.str('dossier à analyser (au lieu de la cible)'), max: t.int('fichiers au maximum', { def: 2000 }), timeout: t.int('secondes par fichier', { def: 60 }) },
    run: async (a, c) => {
      const rules: { name: string; text: string }[] = [];
      if (a.rules) rules.push({ name: 'defaut', text: a.rules });
      if (a.file) { const f = c.session.path(a.file); if (!existsSync(f)) throw new InputError(`Introuvable : ${f}`); if (statSync(f).isDirectory()) { const l: string[] = []; walk(f, l, 5000); for (const q of l) if (/\.yara?$/i.test(q)) rules.push({ name: relative(f, q), text: readFileSync(q, 'utf8') }); } else rules.push({ name: f.split(/[\\/]/).pop()!, text: readFileSync(f, 'utf8') }); }
      if (!rules.length) throw new InputError('Indiquez rules ou file.');
      if (!a.path) { const x = c.target(), r = yaraScan(rules, x.data, a.timeout * 1000); return { data: r.hits.length ? r.hits.map((h) => ({ ...h, motifs: h.motifs.map((m: any) => ({ ...m, adresse: x.isNative && x.program.fromFileOff(Number(m.decalage)) >= 0 ? x.program.fmt(x.program.fromFileOff(Number(m.decalage))) : '' })) })) : 'aucune règle ne correspond', limits: r.warnings.length ? [`${r.warnings.length} avertissement(s) de compilation`] : [] }; }
      const root = c.session.path(a.path), l: string[] = [], out: any[] = [];
      walk(root, l, a.max);
      for (let i = 0; i < l.length; i++) { if (c.signal.aborted) break; c.progress(i, l.length, l[i]); try { if (statSync(l[i]).size > 256 << 20) continue; const r = yaraScan(rules, readFileSync(l[i]), a.timeout * 1000); if (r.hits.length) out.push({ fichier: relative(root, l[i]), regles: r.hits.map((h) => h.regle) }); } catch (e: any) { if (e instanceof InputError) throw e; } await new Promise((r) => setImmediate(r)); }
      return { data: out.length ? out : 'aucune correspondance', limits: [`${l.length} fichiers examinés`] };
    },
  },
  { name: 'crypto', group: 'triage', title: 'Cryptographie', core: true, desc: 'Constantes de chiffrement, d’empreinte, de contrôle, de codage et de compression, avec les fonctions qui les utilisent.', input: { target: TARGET }, run: (_a, c) => { const x = c.target(), l = findCrypto(x); return { data: l.length ? l.map((h) => ({ constante: h.name, famille: h.family, adresse: h.addr >= 0 && x.isNative ? x.program.fmt(h.addr) : '', decalage: '0x' + h.off.toString(16), forme: h.how, fonctions: h.funcs })) : 'aucune constante connue' }; } },
  { name: 'triage', group: 'triage', title: 'Triage', core: true, desc: 'Première lecture d’un binaire : compilateur, empaqueteur, capacités (réseau, fichiers, processus, registre…) avec les fonctions concernées et les techniques MITRE ATT&CK qu’elles trahissent.', input: { target: TARGET, family: t.str('famille de capacités') }, run: (a, c) => { const x = c.target(), caps = capabilities(x).filter((k) => !a.family || k.famille === a.family); return { data: { identite: `${x.ident.type} — ${x.ident.desc}`, entropie: entropy(x.data.subarray(0, 32 << 20)), compilateurs: findCompilers(x), empaqueteurs: findPackers(x), capacites: caps, ...(caps.length ? { techniques_attack: attackSummary(caps) } : {}) }, limits: caps.some((k) => k.attack.length) ? ['techniques ATT&CK : indices statiques (API importées, textes), à confirmer par l’analyse du code'] : [], next: ['crypto', 'api_hashes', 'strings kind=url', 'report'] }; } },
  { name: 'secrets', group: 'security', title: 'Secrets oubliés', desc: 'Cherche des secrets laissés dans un fichier (clés privées, jetons, mots de passe) pour les faire retirer ; valeurs masquées. Accepte un dossier.', input: { target: TARGET, path: t.str('dossier'), max: t.int('fichiers au maximum', { def: 3000 }) }, run: async (a, c) => { if (!a.path) { const l = findSecrets(texts(c.target())); return { data: l.length ? l : 'aucun secret reconnu' }; } const root = c.session.path(a.path), l: string[] = [], out: any[] = []; walk(root, l, a.max); for (let i = 0; i < l.length; i++) { c.progress(i, l.length, l[i]); try { if (statSync(l[i]).size > 64 << 20) continue; const b = readFileSync(l[i]); for (const s of findSecrets(scanStrings(b, { min: 8 }).map((q) => ({ text: q.text, where: `${relative(root, l[i])}:0x${q.off.toString(16)}` })))) out.push(s); } catch { /* illisible */ } if (i % 50 === 0) await new Promise((r) => setImmediate(r)); } return { data: out.length ? out : 'aucun secret reconnu', limits: [`${l.length} fichiers examinés`] }; } },
  {
    name: 'report', group: 'workflow', title: 'Rapport complet', core: true, slow: true, desc: 'Analyse automatique complète : identité, structure, protections, compilateur, symboles, fonctions, capacités, cryptographie, chaînes, annotations. Texte, Markdown ou page HTML autonome (out).',
    input: { target: TARGET, format: t.oneOf(['text', 'markdown', 'html', 'json'] as const, 'format', { def: 'text' }), out: t.str('fichier de sortie (ne doit pas exister)'), sections: t.strs('sections à garder') },
    run: async (a, c) => {
      const x = c.target();
      let r = await buildReport(x, c, reg);
      if (a.sections?.length) r = Object.fromEntries(Object.entries(r).filter(([k]) => a.sections.some((s: string) => k.includes(s))));
      const body = a.format === 'html' ? html(x, r) : a.format === 'markdown' ? markdown(x, r) : a.format === 'json' ? JSON.stringify(r, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), 1) : render(r);
      if (a.out) { c.session.need('write', 'l’écriture du rapport'); const f = c.session.path(a.out); if (existsSync(f)) throw new InputError(`« ${f} » existe déjà.`); writeNew(f, body); return { data: { fichier: f, octets: Buffer.byteLength(body), sections: Object.keys(r) } }; }
      return a.format === 'text' ? { text: body, data: r } : { text: body };
    },
  },
  {
    name: 'protobuf_schemas', group: 'network', title: 'Schémas protobuf', desc: 'Retrouve les fichiers .proto d’origine (FileDescriptorProto) dans n’importe quel binaire, APK, JAR ou archive Go/C++/Python, et les réécrit.',
    input: { target: TARGET, out: t.str('dossier de sortie (ne doit pas exister)'), filter: t.str('regex sur le nom') },
    run: async (a, c) => {
      const x = c.target(), f = rx(a.filter), chunks: Buffer[] = [x.data];
      if (x.data[0] === 0x50 && x.data[1] === 0x4b) { const { zip } = await import('../archive/archive.ts'); for (const e of zip(x.data).entries) if (/\.(dex|so|class|bin|pb|desc|dylib)$/i.test(e.path) && chunks.length < 4000) { try { chunks.push(e.read()); } catch { /* illisible */ } } }
      const list = descriptors(chunks, (b) => { try { return gunzipSync(b, { maxOutputLength: 1 << 24 }); } catch { return null; } }).filter((d) => !f || f.test(d.name));
      if (!list.length) return { data: 'aucun descripteur protobuf trouvé' };
      if (a.out) { c.session.need('write', 'l’export'); const { mkdirSync } = await import('node:fs'), { dirname } = await import('node:path'); const dir = c.session.path(a.out); if (existsSync(dir)) throw new InputError(`« ${dir} » existe déjà.`); for (const d of list) { const p = join(dir, d.name.replace(/\.\.+/g, '_').replace(/[<>:"|?*]/g, '_')); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, protoSource(d)); } return { data: { dossier: dir, fichiers: list.map((d) => d.name) } }; }
      return { text: list.map((d) => `// ===== ${d.name}\n${protoSource(d)}`).join('\n') };
    },
  },
  {
    name: 'batch', group: 'workflow', title: 'Traitement par lots', slow: true, desc: 'Applique un outil à tous les fichiers d’un dossier (filtre possible) et rassemble les résultats.',
    input: { path: t.req('dossier'), tool: t.req('outil'), args: t.any('arguments de l’outil'), filter: t.str('regex sur le chemin'), max: t.int('fichiers au maximum', { def: 200, max: 10000 }), chars: t.int('caractères gardés par fichier', { def: 600 }) },
    run: async (a, c) => {
      const tool = reg.get(a.tool), root = c.session.path(a.path), l: string[] = [], f = rx(a.filter), out: any[] = [];
      if (!tool.input.target) throw new InputError(`« ${a.tool} » ne s’applique pas à un fichier.`);
      if (tool.perm) c.session.need(tool.perm, `« ${tool.title} »`);
      walk(root, l, a.max * 20);
      const files = l.filter((q) => !f || f.test(q)).slice(0, a.max), args = typeof a.args === 'string' ? JSON.parse(a.args) : a.args ?? {};
      for (let i = 0; i < files.length; i++) {
        if (c.signal.aborted) break;
        c.progress(i, files.length, relative(root, files[i]));
        try { const r = await reg.call(a.tool, { ...args, target: files[i] }, c.session, { signal: c.signal, raw: true }); out.push({ fichier: relative(root, files[i]), resultat: reg.format(r, a.chars / 3).text.slice(0, a.chars) }); } catch (e: any) { out.push({ fichier: relative(root, files[i]), erreur: e.message.slice(0, 200) }); }
        const cur = [...c.session.targets.values()].find((t2) => t2.path === files[i]);
        if (cur) c.session.close(cur.id);
        await new Promise((r) => setImmediate(r));
      }
      return { data: out, limits: [`${files.length} fichiers sur ${l.length}`] };
    },
  },
  {
    name: 'job', group: 'workflow', title: 'Tâche de fond', desc: 'Lance un outil long en arrière-plan (start), suit son avancement (status), lit le résultat (result), l’annule (cancel) ou liste les tâches.',
    input: { action: t.oneOf(['start', 'status', 'result', 'cancel', 'list'] as const, 'action', { def: 'list' }), tool: t.str('outil (start)'), args: t.any('arguments (start)'), id: t.str('tâche'), wait: t.int('secondes d’attente (status, result)', { def: 0, max: 300 }) },
    run: async (a, c) => {
      const jobs = c.session.jobs, show = (j: Job) => ({ id: j.id, outil: j.title, etat: j.status, avancement: j.total ? `${j.done}/${j.total}` : '', message: j.message.slice(0, 80), duree_s: Math.round(((j.ended ?? Date.now()) - j.started) / 1000), erreur: j.error });
      if (a.action === 'list') return { data: jobs.size ? [...jobs.values()].map(show) : 'aucune tâche', noEvidence: true };
      if (a.action === 'start') {
        if (!a.tool) throw new InputError('Indiquez tool.');
        const tool = reg.get(a.tool);
        if (tool.perm) c.session.need(tool.perm, `« ${tool.title} »`);
        const j: Job = { id: `j${jobs.size + 1}`, title: a.tool, status: 'en cours', done: 0, total: 0, message: '', started: Date.now(), abort: new AbortController() };
        jobs.set(j.id, j);
        const args = typeof a.args === 'string' ? JSON.parse(a.args) : a.args ?? {};
        if (tool.input.target && !args.target && c.session.current) args.target = c.session.current.id;
        void reg.call(a.tool, args, c.session, { signal: j.abort.signal, progress: (d, n, m) => { j.done = d; j.total = n; j.message = m; } }).then((r) => { j.status = 'terminé'; j.result = r; j.ended = Date.now(); }, (e) => { j.status = j.abort.signal.aborted ? 'annulé' : 'échec'; j.error = e.message; j.ended = Date.now(); });
        await new Promise((r) => setTimeout(r, 30));
        return { data: show(j), next: [`job action=status id=${j.id}`], noEvidence: true };
      }
      const j = jobs.get(a.id ?? [...jobs.keys()].pop() ?? '');
      if (!j) throw new InputError('Tâche inconnue (job action=list).');
      if (a.action === 'cancel') { j.abort.abort(); return { data: show(j), noEvidence: true }; }
      const end = Date.now() + a.wait * 1000;
      while (j.status === 'en cours' && Date.now() < end && !c.signal.aborted) await new Promise((r) => setTimeout(r, 150));
      if (a.action === 'status' || j.status === 'en cours') return { data: show(j), noEvidence: true };
      if (!j.result) throw new InputError(j.error ?? 'Aucun résultat.');
      return { text: reg.format(j.result).text, noEvidence: true };
    },
  },
  { name: 'guide', group: 'workflow', title: 'Mode d’emploi', desc: 'Que faire avec cette cible : suite d’outils conseillée selon son type.', input: { target: TARGET }, run: (_a, c) => { const x = c.target(), T: Record<string, string[]> = { native: ['triage', 'inspect', 'hardening', 'symbols', 'functions sort=size', 'strings kind=url', 'crypto', 'classes', 'decompile func=…', 'xrefs at=…', 'emulate func=…', 'diff other=…', 'report'], rust: ['rust_info', 'rust_functions', 'rust_decompile func=…', 'rust_project out=…'], go: ['go', 'go view=packages', 'go view=types', 'functions filter=main'], dotnet: ['dotnet', 'dotnet view=types', 'dotnet view=type name=…', 'dotnet view=export out=…'], java: ['java', 'java view=classes', 'java view=class name=…', 'java view=export out=…'], android: ['android', 'android view=manifest', 'android view=signature', 'android view=class name=…', 'android view=jni', 'protobuf_schemas', 'secrets'], ios: ['ios', 'ios view=open', 'classes', 'secrets'], archive: ['unpack', 'unpack action=open path=…', 'extract_firmware out=…', 'scan_embedded'], js: ['js', 'js view=modules', 'js view=deobfuscate', 'secrets'], other: ['identify', 'decode', 'strings', 'scan_embedded', 'yara rules=…'] }; const l: string[] = []; if (x.isNative) { l.push(...T.native); const b = x.data; if (b.includes('/rustc/')) l.push(...T.rust); if (b.includes('Go build') || b.includes('.gopclntab')) l.push(...T.go); } else l.push(...(T[({ dotnet: 'dotnet', jar: 'java', war: 'java', class: 'java', apk: 'android', dex: 'android', ipa: 'ios', js: 'js', ts: 'js' } as any)[x.ident.type] ?? (['archive', 'firmware', 'filesystem'].includes(x.ident.category) ? 'archive' : 'other')] ?? T.other)); return { data: { cible: `${x.name} — ${x.ident.desc}`, etapes: l, groupes: Object.entries(GROUPS).map(([k, v]) => `${k} : ${v}`) }, noEvidence: true }; } },
];
