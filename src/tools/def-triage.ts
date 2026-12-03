// Triage, YARA, rapport, schémas protobuf, traitements par lots et tâches de fond.
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { denoAt } from '../formats/deno.ts';
import { readCapped, walkDir, walkLimits } from '../util/files.ts';
import { compileRules, compilePipelines, sigmaRunner, shownFields, LEVELS, type Pipeline, type SigmaRule } from '../formats/sigma.ts';
import { sigmaEvents, type SigmaLog } from '../formats/sigmalogs.ts';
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
  const y = yara(), c = new y.Compiler(), ns = new Map<string, { name: string; sha256: string }>();
  for (const r of rules) { const n = r.name.replace(/\W/g, '_') || 'defaut'; ns.set(n, { name: r.name, sha256: createHash('sha256').update(r.text).digest('hex') }); c.newNamespace(n); try { c.addSource(r.text); } catch (e: any) { throw new InputError(`Règle YARA invalide (${r.name}) : ${e.message ?? e}`); } }
  if (c.errors?.length) throw new InputError(`Règle YARA invalide : ${c.errors.slice(0, 3).join('\n')}`);
  const w = [...(c.warnings ?? [])].map(String), built = c.build(), s = built.scanner(), CAP = 1000;
  s.setTimeoutMs(timeoutMs);
  s.setMaxMatchesPerPattern(CAP);
  const r = s.scan(data), list = r.matchingRules ?? r.matches ?? r.rules ?? [];
  // Chaque correspondance est comptée ; 200 sont montrées par règle, le reste est compté, jamais écarté en silence
  const hits = list.map((m: any) => {
    const shown: any[] = [], capped: string[] = [];
    let total = 0;
    for (const q of m.patterns ?? m.strings ?? []) {
      const ms = q.matches ?? [], id = q.identifier ?? q.name;
      total += ms.length;
      if (ms.length >= CAP) capped.push(id);
      for (const z of ms) if (shown.length < 200) shown.push({ motif: id, decalage: '0x' + Number(z.offset ?? z.range?.start ?? z[0] ?? 0).toString(16), longueur: Number(z.length ?? ((z.range?.end ?? 0) - (z.range?.start ?? 0))) });
    }
    const src = ns.get(m.namespace);
    return { regle: m.identifier ?? m.name ?? m.rule, espace: m.namespace, ...(src ? { fichier_regles: src.name, sha256_regles: src.sha256 } : {}), etiquettes: m.tags ?? [], meta: m.metadata ?? m.meta, correspondances: total, motifs: shown, ...(total > shown.length ? { non_montrees: total - shown.length } : {}), ...(capped.length ? { plafond_atteint: `${capped.join(', ')} : ${CAP} correspondances au plus par motif, il peut y en avoir davantage` } : {}) };
  });
  s.free?.();
  return { hits, warnings: w };
}
/** Chemin affiché avec des barres obliques, quel que soit le système. */
const slash = (p: string) => p.split('\\').join('/');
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

// ───── explain : un fichier expliqué en langage simple ─────
const SCRIPT = /^(?:ps1|psm1|vbs|vba|js|jse|hta|bat|cmd|wsf|sh|py|lua|php)$/;
/** Indices qui méritent l'attention (poids) et ce qu'ils veulent dire, en mots simples. */
const WATCH: [RegExp, number, string][] = [
  [/^T1055/, 3, 'il sait agir à l’intérieur d’autres programmes (injection)'],
  [/^T1056\.001/, 3, 'il peut observer ce qui est tapé au clavier'],
  [/^T1555/, 3, 'il lit des mots de passe enregistrés'],
  [/^T1113/, 2, 'il peut faire des captures d’écran'],
  [/^T1547\.001/, 2, 'il cite les clés de démarrage automatique de Windows'],
  [/^T1543\.003/, 2, 'il peut créer ou modifier un service Windows'],
  [/^T1053/, 2, 'il peut programmer des tâches'],
  [/^T1622/, 2, 'il vérifie s’il est observé par un débogueur'],
  [/^T1497/, 2, 'il cherche à savoir s’il tourne dans une machine virtuelle'],
  [/^T1547\.006/, 3, 'il charge des modules dans le noyau'],
  [/^T1027\.007/, 3, 'il cache les fonctions Windows qu’il appelle'],
];
async function explainTarget(x: Target, c: Ctx, reg: Registry): Promise<{ text: string; data: any; next: string[]; limits: string[] }> {
  // Une étape qui échoue est dite (explication partielle), jamais tue
  const failed: string[] = [];
  const call = async (tool: string, args: any = {}) => { try { return (await reg.call(tool, { target: x.id, ...args }, c.session, { signal: c.signal, raw: true })).out.data; } catch (e: any) { if (c.signal.aborted) throw e; failed.push(`${tool} : ${String(e?.message ?? e).split('\n')[0]}`); return undefined; } };
  const out: string[] = [], points: { w: number; why: string }[] = [], next: string[] = [];
  const plural = (n: number, s: string, p = s + 's') => `${n} ${n > 1 ? p : s}`;
  const list = (l: string[], n = 8) => (l.length > n ? `${l.slice(0, n).join(', ')}, et ${l.length - n} autre(s)` : l.join(', '));
  out.push(`${x.name} : ${x.ident.desc}, ${human(x.data.length)}.`);
  // Signature
  c.progress(1, 8, 'signature');
  const s0 = (await call('verify_signature'))?.signatures?.[0], who = (s: string) => /CN=([^,]+)/.exec(s ?? '')?.[1] ?? /O=([^,]+)/.exec(s ?? '')?.[1] ?? s;
  if (s0?.verdict) {
    if (/MODIFIÉ|INVALIDE/.test(s0.verdict)) { out.push(`Signature : PROBLÈME — ${s0.verdict}. Le fichier n’est plus exactement celui qui a été signé.`); points.push({ w: 4, why: 'signature invalide ou fichier modifié après la signature' }); }
    else if (/ABSENT DES CATALOGUES/.test(s0.verdict)) { out.push('Signature : le fichier se présente comme un composant de Microsoft, mais aucun catalogue de ce système ne le connaît (modifié, ou d’une autre version de Windows).'); points.push({ w: 2, why: 'fichier « de Microsoft » absent des catalogues' }); }
    else if (/valide/.test(s0.verdict)) out.push(`Signature : valide, au nom de ${who(s0.signataire)}${s0.horodatage ? `, apposée le ${String(s0.horodatage).slice(0, 10)}` : ''} ; le fichier est intact depuis.`);
    else if (/^non signé|^format sans signature/.test(s0.verdict) && x.isNative && x.program.pe) { out.push('Signature : aucune. On ne peut pas savoir par ce moyen qui a produit ce programme.'); points.push({ w: 1, why: 'programme Windows non signé' }); }
  }
  if (x.isNative) {
    c.progress(2, 8, 'capacités');
    const tr = await call('triage');
    const comp = (tr?.compilateurs ?? []).map((q: any) => q.nom), pack = (tr?.empaqueteurs ?? []).map((q: any) => q.nom);
    if (comp.length) out.push(`Fabriqué avec : ${list(comp, 4)}.`);
    if (pack.length) { out.push(`Il est compressé ou protégé (${list(pack, 3)}) : une partie de son vrai contenu n’apparaît qu’à l’exécution.`); points.push({ w: 2, why: 'programme compressé ou protégé' }); }
    else if ((tr?.entropie ?? 0) > 7.2) { out.push('Son contenu est très dense (entropie élevée) : une partie pourrait être compressée ou chiffrée.'); points.push({ w: 1, why: 'contenu très dense' }); }
    const caps = (tr?.capacites ?? []) as { capacite: string; attack: string[] }[];
    if (caps.length) out.push(`Ce qu’il peut faire (d’après les fonctions qu’il utilise) : ${list(caps.map((k) => k.capacite), 10)}.`);
    const tech = (tr?.techniques_attack ?? []) as string[];
    if (tech.length) out.push(`Techniques MITRE ATT&CK correspondantes : ${list(tech, 8)}.`);
    for (const [re, w, why] of WATCH) if (tech.some((q) => re.test(q))) points.push({ w, why });
    c.progress(4, 8, 'protections');
    const h = await call('hardening');
    if (h) {
      const missing = Object.entries(h).filter(([k, v]) => v === false && /^(?:ASLR|DEP|CFG|NX|canari de pile|cookie de pile)$/.test(k)).map(([k]) => k);
      if (h.PIE === 'non') missing.push('PIE');
      if (h.RELRO === 'aucun') missing.push('RELRO');
      if (missing.length) { out.push(`Protections absentes contre l’exploitation de failles : ${missing.join(', ')}.`); if (missing.some((m) => /ASLR|DEP|NX/.test(m))) points.push({ w: 1, why: 'protections de base absentes' }); }
      else out.push('Protections de base contre l’exploitation de failles : présentes.');
    }
    next.push('triage', 'syscalls', 'decompile func=…', 'hooks');
  } else if (x.ident.type === 'apk') {
    c.progress(2, 8, 'application');
    const d = await call('android');
    if (d) {
      out.push(`Application Android « ${d.libelle ?? d.paquet} » (${d.paquet}, version ${d.version ?? '?'}), pour Android ${d.sdk?.min ?? '?'} et plus.`);
      const dang = (d.permissions ?? []).filter((q: any) => /dangereuse|spéciale|dangerous|signature/.test(q.niveau ?? '')).map((q: any) => String(q.nom).replace(/^android\.permission\./, ''));
      if (dang.length) { out.push(`Elle demande ${plural(dang.length, 'autorisation sensible', 'autorisations sensibles')} : ${list(dang, 10)}.`); if (dang.some((q: string) => /SMS|CALL_LOG|READ_CONTACTS|RECORD_AUDIO|ACCESSIBILITY|BIND_DEVICE_ADMIN|CAMERA|LOCATION/.test(q))) points.push({ w: 2, why: 'autorisations très sensibles (SMS, contacts, micro, caméra, position…)' }); }
      const exp = Object.values(d.composants ?? {}).flat().filter((q: any) => q?.exporte).length;
      if (exp) out.push(`${plural(exp, 'composant', 'composants')} accessible(s) aux autres applications.`);
      if (d.drapeaux?.debuggable) { out.push('Elle est compilée en mode « déboguable » (inhabituel pour une version publiée).'); points.push({ w: 2, why: 'application déboguable' }); }
      if (d.cadriciels?.length) out.push(`Construite avec : ${list(d.cadriciels, 5)}.`);
    }
    next.push('android view=permissions', 'android view=jni', 'hooks at=…');
  } else if (SCRIPT.test(x.ident.type) || /\.(ps1|vbs|js|jse|hta|bat|cmd|wsf)$/i.test(x.name)) {
    c.progress(2, 8, 'script');
    const d = await call('deobfuscate');
    if (d) {
      const layers = (d.couches ?? []).length;
      out.push(`Script ${d.langage ?? ''}${layers > 1 ? `, masqué en ${layers} couches successives` : ''}.`.replace(' ,', ','));
      if (layers > 1) points.push({ w: 2, why: 'script volontairement masqué' });
      if (d.comportements?.length) { out.push(`Ce qu’il fait une fois démasqué : ${list(d.comportements, 8)}.`); if (d.comportements.some((q: string) => /télécharg|exécut|lance|download/i.test(q))) points.push({ w: 2, why: 'télécharge ou lance d’autres programmes' }); }
    }
    next.push('deobfuscate', 'iocs');
  } else if (['archive', 'firmware', 'filesystem'].includes(x.ident.category)) {
    c.progress(2, 8, 'contenu');
    const l = await call('unpack');
    if (Array.isArray(l)) { const exe = l.filter((e: any) => /\.(exe|dll|sys|so|dylib|apk|jar|ps1|vbs|js|bat|cmd|scr|msi)$/i.test(e.chemin ?? '')); out.push(`Archive de ${plural(l.length, 'élément')}${exe.length ? `, dont ${plural(exe.length, 'programme ou script', 'programmes ou scripts')} (${list(exe.map((e: any) => e.chemin), 5)})` : ''}.`); }
    next.push('unpack', 'extract_firmware out=…', 'sbom');
  }
  // Réseau, secrets, composants
  c.progress(5, 8, 'indicateurs');
  const io = await call('iocs');
  if (io && typeof io === 'object') {
    // Adresses complètes d'abord ; domaines seuls s'ils sont plausibles (pas un fragment de données binaires : « q8g.eu »)
    const urls = (io.url ?? []).filter((q: any) => !q.benin).map((q: any) => q.valeur), plausible = (dm: string) => { const l = dm.split('.'), sld = l[l.length - 2] ?? ''; return dm === dm.toLowerCase() && sld.length >= 4 && !/\d/.test(sld) && !urls.some((u: string) => u.includes(dm)); };
    // Adresse IP : pas un numéro de version (1.2.1.3)
    const ipOk = (v: string) => v.includes(':') || v.split('.').some((o) => Number(o) >= 10);
    const net = [...urls, ...(io.domaine ?? []).filter((q: any) => !q.benin && plausible(q.valeur)).map((q: any) => q.valeur), ...['ipv4', 'ipv6'].flatMap((k) => (io[k] ?? []).filter((q: any) => !q.benin && ipOk(q.valeur)).map((q: any) => q.valeur))];
    if (net.length) out.push(`Adresses réseau qu’il mentionne : ${list(net, 6)} (liste complète : iocs).`);
  }
  const sec = await call('secrets');
  if (Array.isArray(sec) && sec.length) { out.push(`Il contient ${plural(sec.length, 'secret apparent', 'secrets apparents')} (clés, jetons, mots de passe) qui ne devraient pas s’y trouver.`); points.push({ w: 1, why: 'secrets laissés dans le fichier' }); }
  c.progress(7, 8, 'composants');
  const sb = (x.isNative || ['archive'].includes(x.ident.category) || x.ident.type === 'apk') ? await call('sbom', { limit: 100000 }) : undefined;
  if (sb && typeof sb.composants === 'number' && sb.composants && Array.isArray(sb.liste)) {
    // Composants embarqués (bibliothèques intégrées) et dépendances (bibliothèques du système qu'il appelle) : deux choses distinctes
    const emb = sb.liste.filter((r: any) => r.origine !== 'dépendance dynamique'), dyn = sb.liste.length - emb.length;
    if (emb.length) out.push(`Il embarque ${plural(emb.length, 'composant identifié', 'composants identifiés')} (${list(emb.slice(0, 5).map((r: any) => `${r.composant}${r.version && r.version !== '—' ? ' ' + r.version : ''}`), 5)}) ; « sbom vulns=true » cherche leurs failles connues.`);
    if (dyn) out.push(`Il s’appuie sur ${plural(dyn, 'bibliothèque')} ${emb.length ? 'du système' : 'du système (dépendances)'}.`);
  }
  // Niveau d'attention
  const score = points.reduce((s, p) => s + p.w, 0), level = score >= 4 ? 'élevé' : score >= 2 ? 'à examiner' : 'faible';
  out.push('', `Niveau d’attention : ${level.toUpperCase()}${points.length ? ` — ${points.map((p) => p.why).join(' ; ')}` : ' — aucun indice particulier'}.`, 'Ce sont des indices tirés de l’analyse du fichier sans l’exécuter, pas une preuve : un logiciel légitime peut en réunir plusieurs.');
  if (failed.length) out.push(`Explication partielle : ${plural(failed.length, 'étape n’a', 'étapes n’ont')} pas pu être menée(s) (${failed.map((f) => f.split(' : ')[0]).join(', ')}).`);
  return { text: out.join('\n'), data: { niveau: level, indices: points.map((p) => p.why), explication: out.filter(Boolean) }, next: [...next, 'report'], limits: failed.map((f) => `étape impossible — ${f}`) };
}

export const triageTools = (reg: Registry): Tool[] => [
  {
    name: 'yara', group: 'triage', title: 'YARA', core: true, desc: 'Analyse avec des règles YARA (moteur YARA-X embarqué) : règles en texte, fichier ou dossier ; sur la cible ou sur tous les fichiers d’un dossier.',
    input: { target: TARGET, rules: t.str('règles YARA'), file: t.str('fichier ou dossier de règles (.yar, .yara)'), path: t.str('dossier à analyser (au lieu de la cible)'), max: t.int('fichiers au maximum', { def: 2000 }), timeout: t.int('secondes par fichier', { def: 60 }) },
    run: async (a, c) => {
      const rules: { name: string; text: string }[] = [], ruleLimits: string[] = [];
      if (a.rules) rules.push({ name: 'defaut', text: a.rules });
      if (a.file) { const f = c.session.path(a.file); if (!existsSync(f)) throw new InputError(`Introuvable : ${f}`); if (statSync(f).isDirectory()) { const w = walkDir(f, Infinity, (q) => /\.yara?$/i.test(q)); ruleLimits.push(...walkLimits(w, Infinity).map((s) => `règles : ${s}`)); for (const q of w.files) rules.push({ name: relative(f, q), text: readFileSync(q, 'utf8') }); } else rules.push({ name: f.split(/[\\/]/).pop()!, text: readFileSync(f, 'utf8') }); }
      if (!rules.length) throw new InputError('Indiquez rules ou file.');
      if (!a.path) { const x = c.target(), r = yaraScan(rules, x.data, a.timeout * 1000); return { data: r.hits.length ? r.hits.map((h) => ({ ...h, motifs: h.motifs.map((m: any) => ({ ...m, adresse: x.isNative && x.program.fromFileOff(Number(m.decalage)) >= 0 ? x.program.fmt(x.program.fromFileOff(Number(m.decalage))) : '' })) })) : 'aucune règle ne correspond', limits: [...ruleLimits, ...r.warnings.map((x) => `avertissement de compilation : ${x}`)] }; }
      const root = c.session.path(a.path), out: any[] = [], unread: string[] = [], big: string[] = [], w = walkDir(root, a.max), l = w.files;
      let done = 0;
      for (let i = 0; i < l.length; i++) { if (c.signal.aborted) break; c.progress(i, l.length, l[i]); try { const d = readCapped(l[i], 256 << 20); if (!d) { big.push(relative(root, l[i])); continue; } const r = yaraScan(rules, d, a.timeout * 1000); done++; if (r.hits.length) out.push({ fichier: relative(root, l[i]), regles: r.hits.map((h) => h.regle), correspondances: r.hits.reduce((t, h) => t + h.correspondances, 0) }); } catch (e: any) { if (e instanceof InputError) throw e; unread.push(relative(root, l[i])); } await new Promise((r) => setImmediate(r)); }
      const left = l.length - done - big.length - unread.length;
      return { data: out.length ? out : 'aucune correspondance', limits: [...ruleLimits, `${done} fichier(s) examiné(s) sur ${l.length}`, ...walkLimits(w, a.max), ...(big.length ? [`${big.length} fichier(s) de plus de 256 Mio non analysés : ${big.join(', ')}`] : []), ...(unread.length ? [`${unread.length} fichier(s) illisibles : ${unread.join(', ')}`] : []), ...(left ? [`analyse interrompue avant la fin : ${left} fichier(s) non examiné(s)`] : [])] };
    },
  },
  {
    name: 'sigma', group: 'triage', title: 'Règles Sigma', desc: 'Chasse hors ligne avec des règles Sigma (YAML : texte, fichier ou dossier, par exemple le dépôt SigmaHQ), et pipelines pySigma facultatifs (renommage de champs…), sur un journal : Windows (EVTX ; XML de Splunk ou wevtutil ; JSON evtx_dump, Velociraptor, Winlogbeat, NXLog), Sysmon pour Linux, auditd, audit Kubernetes, nuage en JSON (AWS CloudTrail, Google Cloud, Azure, Okta, Microsoft 365, GitHub, Bitbucket), Zeek, serveur web (Apache, Nginx, IIS), proxy (Squid, W3C), clé=valeur (FortiGate) ou texte ; gzip accepté. Correspondances par règle et niveau, techniques ATT&CK, événements en exemple ; règles non applicables, non prises en charge (agrégations, corrélations), sources et champs absents du journal, lignes non lues : tout est compté et dit.',
    input: { target: TARGET, rules: t.str('règles Sigma en YAML'), file: t.str('fichier ou dossier de règles (.yml, .yaml)'), pipeline: t.strs('pipelines pySigma (fichiers YAML) : renommage de champs, conditions ajoutées, changement de source'), level: t.oneOf(['informational', 'low', 'medium', 'high', 'critical'] as const, 'niveau minimal', { def: 'informational' }), examples: t.int('événements montrés par règle', { def: 5 }), max: t.int('fichiers de règles au maximum', { def: 50_000 }) },
    run: async (a, c) => {
      const x = c.target(), rules: SigmaRule[] = [], skipped: { file: string; reason: string }[] = [], limits: string[] = [];
      let pipes: Pipeline[] = [];
      if (a.pipeline?.length) {
        const list = a.pipeline.map((p: string) => { const f = c.session.path(p); if (!existsSync(f) || statSync(f).isDirectory()) throw new InputError(`Pipeline introuvable : ${f}`); return { text: readFileSync(f, 'utf8'), file: f.split(/[\\/]/).pop()! }; });
        try { pipes = compilePipelines(list); } catch (e: any) { throw new InputError(`Pipeline illisible : ${e.message}`); }
      }
      if (a.rules) { const r = compileRules(a.rules, 'texte', pipes); rules.push(...r.rules); skipped.push(...r.skipped); }
      let files = 0, notYaml = 0;
      if (a.file) {
        const f = c.session.path(a.file);
        if (!existsSync(f)) throw new InputError(`Introuvable : ${f}`);
        const dir = statSync(f).isDirectory(), w = dir ? walkDir(f, a.max) : null, l = w ? w.files : [f];
        if (w) limits.push(...walkLimits(w, a.max, 'fichiers de règles'));
        for (let i = 0; i < l.length; i++) {
          const q = l[i];
          if ((i & 63) === 63) { if (c.signal.aborted) throw new InputError(`Lecture des règles interrompue (${i} fichier(s) sur ${l.length}).`); c.progress(i, l.length, 'règles Sigma'); await new Promise((r) => setImmediate(r)); }
          if (!/\.ya?ml$/i.test(q)) { notYaml++; continue; }
          files++;
          const d = readCapped(q, 16 << 20);
          if (!d) { skipped.push({ file: relative(f, q) || q, reason: 'fichier de plus de 16 Mio' }); continue; }
          const r = compileRules(d.toString('utf8'), dir ? relative(f, q) : q.split(/[\\/]/).pop()!, pipes);
          rules.push(...r.rules); skipped.push(...r.skipped);
        }
      }
      if (!a.rules && !a.file) throw new InputError('Indiquez rules (texte YAML) ou file (fichier ou dossier de règles).');
      const min = LEVELS.indexOf(a.level), kept = rules.filter((r) => LEVELS.indexOf(r.level) >= min);
      let lg: SigmaLog;
      try { lg = sigmaEvents(x.data); } catch (e: any) { throw new InputError(`Journal illisible pour Sigma : ${e.message}`); }
      // Événement par événement : progression (octets lus), main rendue régulièrement, arrêt possible
      const run = sigmaRunner(kept, lg.log, a.examples);
      let n = 0, stopped = false;
      for (const e of lg.events) {
        run.feed(e);
        if ((++n & 1023) === 0) {
          if (c.signal.aborted) { stopped = true; break; }
          c.progress(lg.at.pos, lg.size, `${n} événements`);
          await new Promise((r) => setImmediate(r));
        }
      }
      const res = run.done();
      if (stopped) limits.push(`analyse interrompue : ${n} événement(s) lus, environ ${Math.floor((lg.at.pos / Math.max(1, lg.size)) * 100)} % du journal ; le reste n’a pas été examiné`);
      const order = (h: { rule: SigmaRule; count: number }) => LEVELS.indexOf(h.rule.level) * 1e9 + h.count;
      const alerts = res.hits.sort((p, q) => order(q) - order(p)).map((h) => ({
        niveau: h.rule.level, titre: h.rule.title, ...(h.rule.id ? { id: h.rule.id } : {}), evenements: h.count,
        techniques: [...new Set(h.rule.tags.map((t2) => t2.match(/^attack\.(t\d{4}(?:\.\d{3})?)$/i)?.[1].toUpperCase()).filter(Boolean))],
        ...(h.rule.status ? { statut: h.rule.status } : {}), regle: slash(h.rule.file),
        exemples: h.events.map((e) => { const champs = shownFields(e, h.rule.fields), n = Object.keys(champs).length; return { ref: e.ref, ...(e.time ? { date: e.time } : {}), ...(n ? { champs } : {}), ...(!n && e.text ? { texte: e.text.join('\n') } : {}) }; }),
      }));
      const reasons: Record<string, number> = {};
      for (const n of res.notApplicable) reasons[n.reason] = (reasons[n.reason] ?? 0) + 1;
      const empty = res.emptySources.reduce((s, e) => s + e.rules, 0), unread = Object.entries(lg.skipped), nocf = Object.values(res.noCommonField).reduce((s, n) => s + n, 0);
      if (unread.length) limits.push(`parties du journal non lues : ${unread.map(([k, v]) => `${v} ${k}`).join(' ; ')}`);
      if (empty) limits.push(`${empty} règle(s) appliquée(s) sans aucun événement de leur source dans ce journal (détail : regles.sources_absentes_du_journal) : leur silence ne prouve rien`);
      if (nocf) limits.push(`${nocf} règle(s) n’ont trouvé aucun des champs qu’elles lisent dans ce journal d’origine non reconnue : non évaluées (détail : regles.sans_champ_commun_avec_le_journal)`);
      return {
        data: {
          journal: { format: lg.format, evenements: res.scanned, ...(Object.keys(lg.shapes).length ? { formes: lg.shapes } : {}), ...(unread.length ? { non_lus: lg.skipped } : {}), ...(lg.notes.length ? { notes: lg.notes } : {}) },
          regles: { lues: rules.length, gardees_par_niveau: kept.length, appliquees: kept.length - res.notApplicable.length - res.unsupported.length, ...(files ? { fichiers: files } : {}), ...(notYaml ? { fichiers_ignores_non_yaml: notYaml } : {}),
            ...(pipes.length ? { pipelines: pipes.map((p) => ({ nom: p.name, fichier: p.file, priorite: p.priority, transformations: p.items.length, ...(p.notes.length ? { notes: p.notes } : {}) })), transformees_par_pipeline: rules.filter((r) => r.piped?.length).length } : {}),
            non_applicables_a_ce_journal: res.notApplicable.length, ...(res.notApplicable.length ? { raisons: reasons } : {}),
            non_prises_en_charge: res.unsupported.length, ...(res.unsupported.length ? { detail: res.unsupported.map((r) => ({ regle: r.title, raison: r.unsupported, fichier: slash(r.file) })) } : {}),
            ...(empty ? { appliquees_sans_evenement_de_leur_source: empty, sources_absentes_du_journal: Object.fromEntries(res.emptySources.map((s) => [s.source, s.rules])) } : {}),
            ...(nocf ? { sans_champ_commun_avec_le_journal: res.noCommonField } : {}),
            ...(Object.keys(res.missingFields).length ? { champs_absents_du_journal: res.missingFields } : {}),
            ...(skipped.length ? { documents_non_lus: skipped.map((s) => ({ fichier: slash(s.file), raison: s.reason })) } : {}) },
          alertes: alerts.length ? alerts : 'aucune règle applicable ne correspond',
        },
        limits,
        next: alerts.length ? ['iocs', 'windows_artifact'] : undefined,
      };
    },
  },
  { name: 'crypto', group: 'triage', title: 'Cryptographie', core: true, desc: 'Constantes de chiffrement, d’empreinte, de contrôle, de codage et de compression, avec les fonctions qui les utilisent.', input: { target: TARGET }, run: (_a, c) => { const x = c.target(), l = findCrypto(x); return { data: l.length ? l.map((h) => ({ constante: h.name, famille: h.family, adresse: h.addr >= 0 && x.isNative ? x.program.fmt(h.addr) : '', decalage: '0x' + h.off.toString(16), forme: h.how, fonctions: h.funcs })) : 'aucune constante connue' }; } },
  { name: 'triage', group: 'triage', title: 'Triage', core: true, desc: 'Première lecture d’un binaire : compilateur, empaqueteur, capacités (réseau, fichiers, processus, registre…) avec les fonctions concernées et les techniques MITRE ATT&CK qu’elles trahissent.', input: { target: TARGET, family: t.str('famille de capacités') }, run: (a, c) => { const x = c.target(), caps = capabilities(x).filter((k) => !a.family || k.famille === a.family); return { data: { identite: `${x.ident.type} — ${x.ident.desc}`, entropie: entropy(x.data.subarray(0, 32 << 20)), compilateurs: findCompilers(x), empaqueteurs: findPackers(x), capacites: caps, ...(caps.length ? { techniques_attack: attackSummary(caps) } : {}) }, limits: caps.some((k) => k.attack.length) ? ['techniques ATT&CK : indices statiques (API importées, textes), à confirmer par l’analyse du code'] : [], next: ['crypto', 'api_hashes', 'strings kind=url', 'report'] }; } },
  { name: 'secrets', group: 'security', title: 'Secrets oubliés', desc: 'Cherche des secrets laissés dans un fichier (clés privées, jetons, mots de passe) pour les faire retirer ; valeurs masquées. Accepte un dossier.', input: { target: TARGET, path: t.str('dossier'), max: t.int('fichiers au maximum', { def: 3000 }) }, run: async (a, c) => { if (!a.path) { const l = findSecrets(texts(c.target())); return { data: l.length ? l : 'aucun secret reconnu' }; } const root = c.session.path(a.path), out: any[] = [], big: string[] = [], unread: string[] = [], w = walkDir(root, a.max), l = w.files; let done = 0; for (let i = 0; i < l.length; i++) { if (c.signal.aborted) break; c.progress(i, l.length, l[i]); try { const b = readCapped(l[i], 256 << 20); if (!b) { big.push(relative(root, l[i])); continue; } for (const s of findSecrets(scanStrings(b, { min: 8 }).map((q) => ({ text: q.text, where: `${relative(root, l[i])}:0x${q.off.toString(16)}` })))) out.push(s); done++; } catch { unread.push(relative(root, l[i])); } if (i % 50 === 0) await new Promise((r) => setImmediate(r)); } const left = l.length - done - big.length - unread.length; return { data: out.length ? out : 'aucun secret reconnu', limits: [`${done} fichier(s) examiné(s) sur ${l.length}`, ...walkLimits(w, a.max), ...(left ? [`analyse interrompue avant la fin : ${left} fichier(s) non examiné(s)`] : []), ...(big.length ? [`${big.length} fichier(s) de plus de 256 Mio non examinés : ${big.join(', ')}`] : []), ...(unread.length ? [`${unread.length} fichier(s) illisibles : ${unread.join(', ')}`] : [])] }; } },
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
      const tool = reg.get(a.tool), root = c.session.path(a.path), f = rx(a.filter), out: any[] = [];
      if (!tool.input.target) throw new InputError(`« ${a.tool} » ne s’applique pas à un fichier.`);
      if (tool.perm) c.session.need(tool.perm, `« ${tool.title} »`);
      // Le plafond porte sur les fichiers retenus par le filtre : « max » fichiers traités, et dit s'il en reste
      const w = walkDir(root, a.max, f ? (q) => f.test(q) : undefined), files = w.files, args = typeof a.args === 'string' ? JSON.parse(a.args) : a.args ?? {};
      let cut = 0;
      for (let i = 0; i < files.length; i++) {
        if (c.signal.aborted) break;
        c.progress(i, files.length, relative(root, files[i]));
        try { const r = await reg.call(a.tool, { ...args, target: files[i] }, c.session, { signal: c.signal, raw: true }), txt = reg.format(r, a.chars / 3).text; if (txt.length > a.chars) cut++; out.push({ fichier: relative(root, files[i]), resultat: txt.slice(0, a.chars) }); } catch (e: any) { out.push({ fichier: relative(root, files[i]), erreur: e.message }); }
        const cur = [...c.session.targets.values()].find((t2) => t2.path === files[i]);
        if (cur) c.session.close(cur.id);
        await new Promise((r) => setImmediate(r));
      }
      return { data: out, limits: [`${out.length} fichier(s) traité(s) sur ${files.length}${f ? ' retenu(s) par le filtre' : ''}`, ...walkLimits(w, a.max), ...(cut ? [`${cut} résultat(s) coupé(s) à ${a.chars} caractères (paramètre chars)`] : []), ...(out.length < files.length ? [`traitement interrompu avant la fin : ${files.length - out.length} fichier(s) non traité(s)`] : [])] };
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
  {
    name: 'explain', group: 'workflow', title: 'Explication en clair', core: true, slow: true,
    desc: 'Explique un fichier en langage simple, pour quelqu’un qui n’est pas spécialiste : ce que c’est, qui l’a signé, ce qu’il peut faire (et les techniques MITRE ATT&CK correspondantes), avec qui il communique, ce qu’il embarque, quelles protections lui manquent, et un niveau d’attention justifié par des indices nommés (jamais une preuve). Programmes de tous systèmes, applications Android, scripts, archives.',
    input: { target: TARGET },
    run: async (_a, c) => explainTarget(c.target(), c, reg),
  },
  { name: 'guide', group: 'workflow', title: 'Mode d’emploi', desc: 'Que faire avec cette cible : suite d’outils conseillée selon son type.', input: { target: TARGET }, run: (_a, c) => { const x = c.target(), T: Record<string, string[]> = { native: ['triage', 'inspect', 'hardening', 'symbols', 'functions sort=size', 'strings kind=url', 'crypto', 'classes', 'decompile func=…', 'xrefs at=…', 'emulate func=…', 'diff other=…', 'report'], rust: ['rust_info', 'rust_functions', 'rust_decompile func=…', 'rust_project out=…'], go: ['go', 'go view=packages', 'go view=types', 'functions filter=main'], dotnet: ['dotnet', 'dotnet view=types', 'dotnet view=type name=…', 'dotnet view=export out=…'], java: ['java', 'java view=classes', 'java view=class name=…', 'java view=export out=…'], android: ['android', 'android view=manifest', 'android view=signature', 'android view=class name=…', 'android view=jni', 'protobuf_schemas', 'secrets'], ios: ['ios', 'ios view=open', 'classes', 'secrets'], archive: ['unpack', 'unpack action=open path=…', 'extract_firmware out=…', 'scan_embedded'], js: ['js', 'js view=modules', 'js view=routes', 'js view=deobfuscate', 'secrets'], other: ['identify', 'decode', 'strings', 'scan_embedded', 'yara rules=…'] }; const l: string[] = []; if (x.isNative) { l.push(...T.native); const b = x.data; if (b.includes('/rustc/')) l.push(...T.rust); if (b.includes('Go build') || b.includes('.gopclntab')) l.push(...T.go); } else l.push(...(T[({ dotnet: 'dotnet', jar: 'java', war: 'java', class: 'java', apk: 'android', dex: 'android', ipa: 'ios', js: 'js', ts: 'js' } as any)[x.ident.type] ?? (['archive', 'firmware', 'filesystem'].includes(x.ident.category) ? 'archive' : 'other')] ?? T.other)); const first: Record<string, string[]> = { esp: ['firmware'], md: ['decode', 'unpack'], n64: ['decode', 'unpack'], nds: ['decode', 'unpack'], xar: ['package'], uefi: ['uefi'], uefifv: ['uefi'], labview: ['decode', 'unpack'] }; if (first[x.ident.type]) l.unshift(...first[x.ident.type].filter((q) => !l.includes(q))); if (x.isNative && denoAt(x.data) >= 0) l.unshift('decode', 'unpack'); return { data: { cible: `${x.name} — ${x.ident.desc}`, etapes: l, groupes: Object.entries(GROUPS).map(([k, v]) => `${k} : ${v}`) }, noEvidence: true }; } },
];
