// Triage, YARA, report, protobuf schemas, batch processing and background jobs.
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { denoAt } from '../formats/deno.ts';
import { readCapped, readTextOrFolder, walkDir, walkLimits } from '../util/files.ts';
import { compileRules, compilePipelines, sigmaRunner, shownFields, LEVELS, SIGMA_MAX_STOPS, type Pipeline, type SigmaRule } from '../formats/sigma.ts';
import { duration } from '../util/regexguard.ts';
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
import { contents, newLeft, leftNotes } from '../archive/contents.ts';
import { textsOf, piecesOf, isBox, boxSummary, MEDIA } from './inside.ts';
import { hardening } from './def-native.ts';
import { rustInfo } from '../rust/decompile.ts';
import { autoDebug } from '../native/debuginfo.ts';
import { entropy, human } from '../util/bin.ts';
import { cutList, cutText, plural } from '../util/cut.ts';
import { descriptors, protoSource } from '../formats/protodesc.ts';
import { GROUPS } from '../core/registry.ts';
import { writeNew } from '../util/write.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
let yx: any;
/** Embedded YARA-X (WebAssembly). */
function yara(): any { if (!yx) { const req = createRequire(import.meta.url), m = req('@virustotal/yara-x'); m.initSync({ module: readFileSync(req.resolve('@virustotal/yara-x').replace(/yara_x_js\.js$/, 'yara_x_js_bg.wasm')) }); yx = m; } return yx; }
export function yaraScan(rules: { name: string; text: string }[], data: Uint8Array, timeoutMs: number): { hits: any[]; warnings: string[] } {
  const y = yara(), c = new y.Compiler(), ns = new Map<string, { name: string; sha256: string }>();
  for (const r of rules) { const n = r.name.replace(/\W/g, '_') || 'default'; ns.set(n, { name: r.name, sha256: createHash('sha256').update(r.text).digest('hex') }); c.newNamespace(n); try { c.addSource(r.text); } catch (e: any) { throw new InputError(`Invalid YARA rule (${r.name}): ${e.message ?? e}`); } }
  if (c.errors?.length) throw new InputError(`Invalid YARA rule: ${c.errors.slice(0, 3).join('\n')}`);
  const w = [...(c.warnings ?? [])].map(String), built = c.build(), s = built.scanner(), CAP = 1000;
  s.setTimeoutMs(timeoutMs);
  s.setMaxMatchesPerPattern(CAP);
  const r = s.scan(data), list = r.matchingRules ?? r.matches ?? r.rules ?? [];
  // Every match is counted; 200 are shown per rule, the rest is counted, never silently dropped
  const hits = list.map((m: any) => {
    const shown: any[] = [], capped: string[] = [];
    let total = 0;
    for (const q of m.patterns ?? m.strings ?? []) {
      const ms = q.matches ?? [], id = q.identifier ?? q.name;
      total += ms.length;
      if (ms.length >= CAP) capped.push(id);
      for (const z of ms) if (shown.length < 200) shown.push({ pattern: id, offset: '0x' + Number(z.offset ?? z.range?.start ?? z[0] ?? 0).toString(16), length: Number(z.length ?? ((z.range?.end ?? 0) - (z.range?.start ?? 0))) });
    }
    const src = ns.get(m.namespace);
    return { rule: m.identifier ?? m.name ?? m.rule, namespace: m.namespace, ...(src ? { rules_file: src.name, rules_sha256: src.sha256 } : {}), tags: m.tags ?? [], meta: m.metadata ?? m.meta, matches: total, patterns: shown, ...(total > shown.length ? { not_shown: total - shown.length } : {}), ...(capped.length ? { cap_reached: `${capped.join(', ')}: at most ${plural(CAP, 'match', 'matches')} per pattern, there may be more` } : {}) };
  });
  s.free?.();
  return { hits, warnings: w };
}
/** Path shown with forward slashes, whatever the system. */
const slash = (p: string) => p.split('\\').join('/');
const texts = (x: Target, left = newLeft(), signal?: AbortSignal) => textsOf(x, left, 5, { signal });

async function buildReport(x: Target, c: Ctx, reg: Registry): Promise<any> {
  const r: any = { identity: { ...identity(x), ...x.hashes, entropy: entropy(x.data) } }, step = async (k: string, f: () => any) => { c.progress(Object.keys(r).length, 16, k); try { const v = await f(); if (v !== undefined && v !== null && !(Array.isArray(v) && !v.length)) r[k] = v; } catch (e: any) { r[k] = `unavailable: ${e.message}`; } };
  const over: Record<string, [string, any]> = { dotnet: ['dotnet', {}], jar: ['java', {}], war: ['java', {}], class: ['java', {}], apk: ['android', {}], dex: ['android', {}], wasm: ['wasm', {}], pyc: ['python', { view: 'overview' }], hermes: ['hermes', {}], v8cache: ['v8cache', {}], beam: ['beam', {}], pdf: ['pdf', {}], pcap: ['pcap', {}], sqlite: ['sqlite', {}], ipa: ['ios', {}], il2cpp: ['il2cpp', {}], pickle: ['model', {}], js: ['js', {}], uefi: ['uefi', {}], evm: ['evm', {}], spirv: ['gpu', {}], dxbc: ['gpu', {}], metallib: ['gpu', {}], gpuobj: ['gpu', {}], fatbin: ['gpu', {}], ptx: ['gpu', {}], sigrok: ['signal', {}], vcd: ['signal', {}], nib: ['apple_resources', {}], bom: ['apple_resources', { limit: 100 }], linux: ['linux_kernel', {}], hap: ['harmony', {}], ohpkg: ['harmony', {}], abc: ['harmony', {}] };
  const ov = over[x.ident.type] ?? (x.ident.category === 'model' && x.ident.type !== 'tfrecord' ? ['model', {}] as [string, any] : undefined);
  if (ov) await step('overview', async () => (await reg.call(ov[0], { target: x.id, ...ov[1] }, c.session, { signal: c.signal, raw: true })).out.data);
  if (isBox(x)) await step('contents', () => boxSummary(x, c.signal).data);
  if (x.isNative) {
    const p = x.program;
    await step('structure', async () => (await reg.call('inspect', { target: x.id }, c.session, { raw: true })).out.data);
    await step('sections', () => cutList(p.segs.filter((s) => s.name !== 'HEADER').map((s) => ({ name: s.name, start: p.fmt(s.start), size: s.end - s.start, permissions: `${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'}`, entropy: Math.round(entropy(s.data) * 100) / 100 })), 100));
    await step('protections', () => hardening(x));
    await step('compilers', () => findCompilers(x));
    await step('packers', () => findPackers(x));
    await step('debug_symbols', () => autoDebug(x, p).notes);
    await step('analysis', () => { const an = x.analysis, cov = an.coverage(); return { functions: an.funcs.size, named: an.list.filter((f) => !/^(sub|thunk_sub)_/.test(f.name)).length, covered_code: `${cov.percent.toFixed(1)}%`, duration_ms: Math.round(an.ms), largest: an.list.slice().sort((a, b) => b.size - a.size).slice(0, 10).map((f) => `${an.display(f)} ${p.fmt(f.addr)} (${plural(f.size, 'byte')})`), most_called: an.list.filter((f) => !f.isImport).map((f) => ({ f, n: an.callers(f.addr).length })).sort((a, b) => b.n - a.n).slice(0, 10).map((q) => `${an.display(q.f)} (${plural(q.n, 'call')})`) }; });
    await step('rust', () => { const i = rustInfo(x); return i.isRust ? { rustc: i.rustc, commit: i.commit, crates: i.crates.map((k) => `${k.name} ${k.version ?? ''}`.trim()) } : undefined; });
    await step('capabilities', () => capabilities(x));
    await step('attack_techniques', () => (Array.isArray(r.capabilities) ? attackSummary(r.capabilities) : undefined));
    await step('cryptography', () => cutList(findCrypto(x).map((h) => ({ constant: h.name, family: h.family, address: h.addr >= 0 ? p.fmt(h.addr) : '0x' + h.off.toString(16), functions: cutList(h.funcs, 8) })), 80));
    await step('imports_by_library', () => { const m = new Map<string, number>(); for (const i of p.imports) m.set(i.lib || '?', (m.get(i.lib || '?') ?? 0) + 1); return cutList([...m].sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ library: k, functions: v })), 60); });
    await step('exports', () => cutList(p.exports.map((e) => e.name), 100));
  }
  await step('notable_strings', () => { const seen = new Map<string, Set<string>>(); for (const s of texts(x)) { for (const k of classify(s.text)) { if (!/^(url|ip|email|path|registry|domain|guid|command|key)$/.test(k)) continue; let q = seen.get(k); if (!q) seen.set(k, (q = new Set())); q.add(s.text); } } return Object.fromEntries([...seen].map(([k, q]) => [k, cutList([...q].map((v) => cutText(v, 160)), 25)])); });
  await step('secrets', () => findSecrets(texts(x)));
  await step('annotations', () => cutList(c.session.db.notes(x.sha256).map((n) => ({ kind: n.kind, address: x.isNative ? x.program.fmt(n.addr) : n.addr, value: cutText(`${n.key} ${n.value}`.trim(), 160) })), 200));
  await step('open_questions', () => c.session.db.unknowns(x.sha256).map((u) => ({ state: u.status, question: u.question, response: u.resolution ?? '' })));
  return r;
}
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const title = (k: string) => k.replace(/_/g, ' ').replace(/^./, (q) => q.toUpperCase());
function markdown(x: Target, r: any): string { return `# Report: ${x.name}\n\nGenerated by Opsis on ${new Date().toISOString().slice(0, 19).replace('T', ' ')}. Static analysis: the target was not executed.\n\n${Object.entries(r).map(([k, v]) => `## ${title(k)}\n\n${table(v)}`).join('\n\n')}\n`; }
function table(v: any): string { if (Array.isArray(v) && v.length && v.every((o) => o && typeof o === 'object' && !Array.isArray(o))) { const ks = [...new Set(v.flatMap((o) => Object.keys(o)))], cell = (q: any) => (Array.isArray(q) ? q.join(', ') : q === undefined || q === null ? '' : typeof q === 'object' ? JSON.stringify(q) : String(q)).replace(/\|/g, '\\|').replace(/\r?\n/g, ' '); return `| ${ks.join(' | ')} |\n|${ks.map(() => '---').join('|')}|\n${v.map((o) => `| ${ks.map((k) => cell(o[k])).join(' | ')} |`).join('\n')}`; } return '```\n' + render(v).replace(/```/g, "'''") + '\n```'; }
function html(x: Target, r: any): string {
  const cell = (q: any): string => (q === undefined || q === null ? '' : Array.isArray(q) ? (q.every((z) => typeof z !== 'object') ? esc(q.join(', ')) : q.map(cell).join('<br>')) : typeof q === 'object' ? `<table>${Object.entries(q).map(([k, v]) => `<tr><th>${esc(title(k))}</th><td>${cell(v)}</td></tr>`).join('')}</table>` : typeof q === 'boolean' ? (q ? 'yes' : 'no') : esc(String(q)));
  const block = (v: any): string => { if (Array.isArray(v) && v.length && v.every((o) => o && typeof o === 'object' && !Array.isArray(o))) { const ks = [...new Set(v.flatMap((o) => Object.keys(o)))]; return `<div class="s"><table><thead><tr>${ks.map((k) => `<th>${esc(title(k))}</th>`).join('')}</tr></thead><tbody>${v.map((o) => `<tr>${ks.map((k) => `<td>${cell(o[k])}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`; } return `<div class="s">${cell(v)}</div>`; };
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Report: ${esc(x.name)}</title><style>:root{color-scheme:light dark;--a:#b9501b}body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;max-width:1200px;margin:0 auto;padding:24px}h1{margin-bottom:4px}h2{border-bottom:2px solid var(--a);padding-bottom:4px;margin-top:32px}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:4px 10px 4px 0;border-bottom:1px solid #8884;overflow-wrap:anywhere}th{white-space:nowrap;color:#888}td{font-family:Consolas,monospace;font-size:13px}.s{overflow-x:auto}nav a{margin-right:12px;color:var(--a)}</style></head><body><h1>${esc(x.name)}</h1><p>${esc(x.ident.desc)} — ${human(x.data.length)} — generated by Opsis on ${new Date().toISOString().slice(0, 10)}. Static analysis, nothing executed.</p><nav>${Object.keys(r).map((k) => `<a href="#${k}">${esc(title(k))}</a>`).join('')}</nav>${Object.entries(r).map(([k, v]) => `<h2 id="${k}">${esc(title(k))}</h2>${block(v)}`).join('')}</body></html>`;
}

// ───── explain: a file explained in plain language ─────
const SCRIPT = /^(?:ps1|psm1|vbs|vba|js|jse|hta|bat|cmd|wsf|sh|py|lua|php)$/;
/** Clues that deserve attention (weight) and what they mean, in plain words. */
const WATCH: [RegExp, number, string][] = [
  [/^T1055/, 3, 'it can act inside other programs (injection)'],
  [/^T1056\.001/, 3, 'it can watch what is typed on the keyboard'],
  [/^T1555/, 3, 'it reads saved passwords'],
  [/^T1113/, 2, 'it can take screenshots'],
  [/^T1547\.001/, 2, 'it mentions Windows autostart keys'],
  [/^T1543\.003/, 2, 'it can create or modify a Windows service'],
  [/^T1053/, 2, 'it can schedule tasks'],
  [/^T1622/, 2, 'it checks whether a debugger is watching it'],
  [/^T1497/, 2, 'it tries to find out whether it runs in a virtual machine'],
  [/^T1547\.006/, 3, 'it loads kernel modules'],
  [/^T1027\.007/, 3, 'it hides the Windows functions it calls'],
];
async function explainTarget(x: Target, c: Ctx, reg: Registry): Promise<{ text: string; data: any; next: string[]; limits: string[] }> {
  // A step that fails is reported (partial explanation), never hidden
  const failed: string[] = [];
  const call = async (tool: string, args: any = {}) => { try { return (await reg.call(tool, { target: x.id, ...args }, c.session, { signal: c.signal, raw: true })).out.data; } catch (e: any) { if (c.signal.aborted) throw e; failed.push(`${tool}: ${String(e?.message ?? e).split('\n')[0]}`); return undefined; } };
  const out: string[] = [], points: { w: number; why: string }[] = [], next: string[] = [];
  const plural = (n: number, s: string, p = s + 's') => `${n} ${n > 1 ? p : s}`;
  const list = (l: string[], n = 8) => (l.length > n ? `${l.slice(0, n).join(', ')}, and ${l.length - n} more` : l.join(', '));
  out.push(`${x.name}: ${x.ident.desc}, ${human(x.data.length)}.`);
  // Signature
  c.progress(1, 8, 'signature');
  const s0 = (await call('verify_signature'))?.signatures?.[0], who = (s: string) => /CN=([^,]+)/.exec(s ?? '')?.[1] ?? /O=([^,]+)/.exec(s ?? '')?.[1] ?? s;
  if (s0?.verdict) {
    if (/MODIFIED|INVALID/.test(s0.verdict)) { out.push(`Signature: PROBLEM — ${s0.verdict}. The file is no longer exactly the one that was signed.`); points.push({ w: 4, why: 'invalid signature or file modified after signing' }); }
    else if (/NOT IN CATALOGS/.test(s0.verdict)) { out.push('Signature: the file presents itself as a Microsoft component, but no catalog of this system knows it (modified, or from another version of Windows).'); points.push({ w: 2, why: '“Microsoft” file missing from the catalogs' }); }
    else if (/valid/.test(s0.verdict)) out.push(`Signature: valid, signed by ${who(s0.signer)}${s0.timestamp ? ` on ${String(s0.timestamp).slice(0, 10)}` : ''}; the file is intact since.`);
    else if (/^unsigned|^format with no/.test(s0.verdict) && x.isNative && x.program.pe) { out.push('Signature: none. There is no way to know this way who produced this program.'); points.push({ w: 1, why: 'unsigned Windows program' }); }
  }
  if (x.isNative) {
    c.progress(2, 8, 'capabilities');
    const tr = await call('triage');
    const comp = (tr?.compilers ?? []).map((q: any) => q.name), pack = (tr?.packers ?? []).map((q: any) => q.name);
    if (comp.length) out.push(`Built with: ${list(comp, 4)}.`);
    if (pack.length) { out.push(`It is compressed or protected (${list(pack, 3)}): part of its real content only appears at run time.`); points.push({ w: 2, why: 'compressed or protected program' }); }
    else if ((tr?.entropy ?? 0) > 7.2) { out.push('Its content is very dense (high entropy): part of it could be compressed or encrypted.'); points.push({ w: 1, why: 'very dense content' }); }
    const caps = (tr?.capabilities ?? []) as { capability: string; attack: string[] }[];
    if (caps.length) out.push(`What it can do (judging by the functions it uses): ${list(caps.map((k) => k.capability), 10)}.`);
    const tech = (tr?.attack_techniques ?? []) as string[];
    if (tech.length) out.push(`Matching MITRE ATT&CK techniques: ${list(tech, 8)}.`);
    for (const [re, w, why] of WATCH) if (tech.some((q) => re.test(q))) points.push({ w, why });
    c.progress(4, 8, 'protections');
    const h = await call('hardening');
    if (h) {
      const missing = Object.entries(h).filter(([k, v]) => v === false && /^(?:ASLR|DEP|CFG|NX|stack canary|stack cookie)$/.test(k)).map(([k]) => k);
      if (h.PIE === false) missing.push('PIE');
      if (h.RELRO === 'no') missing.push('RELRO');
      if (missing.length) { out.push(`Missing exploit mitigations: ${missing.join(', ')}.`); if (missing.some((m) => /ASLR|DEP|NX/.test(m))) points.push({ w: 1, why: 'basic exploit mitigations missing' }); }
      else out.push('Basic exploit mitigations: present.');
    }
    next.push('triage', 'syscalls', 'decompile func=…', 'hooks');
  } else if (x.ident.type === 'apk') {
    c.progress(2, 8, 'application');
    const d = await call('android');
    if (d) {
      out.push(`Android application “${d.label ?? d.package}” (${d.package}, version ${d.version ?? '?'}), for Android ${d.sdk?.min ?? '?'} and later.`);
      const dang = (d.permissions ?? []).filter((q: any) => /dangerous|special|signature/.test(q.level ?? '')).map((q: any) => String(q.name).replace(/^android\.permission\./, ''));
      if (dang.length) { out.push(`It requests ${plural(dang.length, 'sensitive permission', 'sensitive permissions')}: ${list(dang, 10)}.`); if (dang.some((q: string) => /SMS|CALL_LOG|READ_CONTACTS|RECORD_AUDIO|ACCESSIBILITY|BIND_DEVICE_ADMIN|CAMERA|LOCATION/.test(q))) points.push({ w: 2, why: 'very sensitive permissions (SMS, contacts, microphone, camera, location…)' }); }
      const exp = Object.values(d.components ?? {}).flat().filter((q: any) => q?.exported).length;
      if (exp) out.push(`${plural(exp, 'component', 'components')} exposed to other applications.`);
      if (d.flags?.debuggable) { out.push('It is built in “debuggable” mode (unusual for a released version).'); points.push({ w: 2, why: 'debuggable application' }); }
      if (d.frameworks?.length) out.push(`Built with: ${list(d.frameworks, 5)}.`);
    }
    next.push('android view=permissions', 'android view=jni', 'hooks at=…');
  } else if (SCRIPT.test(x.ident.type) || /\.(ps1|vbs|js|jse|hta|bat|cmd|wsf)$/i.test(x.name)) {
    c.progress(2, 8, 'script');
    const d = await call('deobfuscate');
    if (d) {
      const layers = (d.layers ?? []).length;
      const LANG: Record<string, string> = { powershell: 'PowerShell', vbscript: 'VBScript', batch: 'Batch', javascript: 'JavaScript' };
      const lang = d.language ? LANG[d.language] ?? d.language : 'Script';
      out.push(layers > 1 ? `${lang} code obfuscated in ${layers} successive layers.` : `${lang}${d.language ? ' script' : ''}, no encoded layer found.`);
      if (layers > 1) points.push({ w: 2, why: 'deliberately obfuscated script' });
      if (d.behaviors?.length) { out.push(`What it does once deobfuscated: ${list(d.behaviors, 8)}.`); if (d.behaviors.some((q: string) => /download|execut|launch|start/i.test(q))) points.push({ w: 2, why: 'downloads or launches other programs' }); }
    }
    next.push('deobfuscate', 'iocs');
  } else if (['archive', 'firmware', 'filesystem'].includes(x.ident.category)) {
    c.progress(2, 8, 'content');
    const l = await call('unpack');
    if (Array.isArray(l)) { const exe = l.filter((e: any) => /\.(exe|dll|sys|so|dylib|apk|jar|ps1|vbs|js|bat|cmd|scr|msi)$/i.test(e.path ?? '')); out.push(`Archive of ${plural(l.length, 'item')}${exe.length ? `, including ${plural(exe.length, 'program or script', 'programs or scripts')} (${list(exe.map((e: any) => e.path), 5)})` : ''}.`); }
    next.push('unpack', 'extract_firmware out=…', 'sbom');
  }
  // Network, secrets, components
  c.progress(5, 8, 'indicators');
  const io = await call('iocs');
  if (io && typeof io === 'object') {
    // Full addresses first; bare domains only if plausible (not a fragment of binary data: “q8g.eu”)
    const urls = (io.url ?? []).filter((q: any) => !q.benign).map((q: any) => q.value), plausible = (dm: string) => { const l = dm.split('.'), sld = l[l.length - 2] ?? ''; return dm === dm.toLowerCase() && sld.length >= 4 && !/\d/.test(sld) && !urls.some((u: string) => u.includes(dm)); };
    // IP address: not a version number (1.2.1.3)
    const ipOk = (v: string) => v.includes(':') || v.split('.').some((o) => Number(o) >= 10);
    const net = [...urls, ...(io.domain ?? []).filter((q: any) => !q.benign && plausible(q.value)).map((q: any) => q.value), ...['ipv4', 'ipv6'].flatMap((k) => (io[k] ?? []).filter((q: any) => !q.benign && ipOk(q.value)).map((q: any) => q.value))];
    if (net.length) out.push(`Network addresses it mentions: ${list(net, 6)} (full list: iocs).`);
  }
  const sec = await call('secrets');
  if (Array.isArray(sec) && sec.length) { out.push(`It contains ${plural(sec.length, 'apparent secret', 'apparent secrets')} (keys, tokens, passwords) that should not be there.`); points.push({ w: 1, why: 'secrets left in the file' }); }
  c.progress(7, 8, 'components');
  const sb = (x.isNative || ['archive'].includes(x.ident.category) || x.ident.type === 'apk') ? await call('sbom', { limit: 100000 }) : undefined;
  if (sb && typeof sb.components === 'number' && sb.components && Array.isArray(sb.list)) {
    // Embedded components (built-in libraries) and dependencies (system libraries it calls): two different things
    const emb = sb.list.filter((r: any) => r.origin !== 'dynamic dependency'), dyn = sb.list.length - emb.length;
    if (emb.length) out.push(`It embeds ${plural(emb.length, 'identified component', 'identified components')} (${list(emb.map((r: any) => `${r.component}${r.version && r.version !== '—' ? ' ' + r.version : ''}`), 5)}); “sbom vulns=true” looks up their known vulnerabilities.`);
    if (dyn) out.push(`It relies on ${plural(dyn, 'library', 'libraries')} ${emb.length ? 'of the system' : 'of the system (dependencies)'}.`);
  }
  // Attention level
  const score = points.reduce((s, p) => s + p.w, 0), level = score >= 4 ? 'high' : score >= 2 ? 'medium' : 'low';
  out.push('', `Attention level: ${level.toUpperCase()}${points.length ? ` — ${points.map((p) => p.why).join('; ')}` : ' — no particular clue'}.`, 'These are clues drawn from analyzing the file without running it, not proof: legitimate software can show several of them.');
  if (failed.length) out.push(`Partial explanation: ${plural(failed.length, 'step', 'steps')} could not be carried out (${failed.map((f) => f.split(': ')[0]).join(', ')}).`);
  return { text: out.join('\n'), data: { level: level, signals: points.map((p) => p.why), explanation: out.filter(Boolean) }, next: [...next, 'report'], limits: failed.map((f) => `step failed — ${f}`) };
}

export const triageTools = (reg: Registry): Tool[] => [
  {
    name: 'yara', group: 'triage', title: 'YARA', core: true, desc: 'Scan with YARA rules (embedded YARA-X engine): rules as text, file or folder; on the target or on every file of a folder.',
    input: { target: TARGET, rules: t.str('YARA rules'), file: t.str('rule file or folder (.yar, .yara)'), path: t.str('folder to scan (instead of the target)'), max: t.int('maximum number of files', { def: 2000 }), timeout: t.int('seconds per file', { def: 60 }) },
    run: async (a, c) => {
      const rules: { name: string; text: string }[] = [], ruleLimits: string[] = [];
      if (a.rules) rules.push({ name: 'default', text: a.rules });
      if (a.file) { const f = c.session.path(a.file), one = readTextOrFolder(f); if (one === null) { const w = walkDir(f, Infinity, (q) => /\.yara?$/i.test(q)); ruleLimits.push(...walkLimits(w, Infinity).map((s) => `rules: ${s}`)); for (const q of w.files) rules.push({ name: relative(f, q), text: readFileSync(q, 'utf8') }); } else rules.push({ name: f.split(/[\\/]/).pop()!, text: one }); }
      if (!rules.length) throw new InputError('Give rules or file.');
      if (!a.path) {
        const x = c.target(), r = yaraScan(rules, x.data, a.timeout * 1000), left = newLeft(), hits: any[] = r.hits.map((h) => ({ ...h, patterns: h.patterns.map((m: any) => ({ ...m, address: x.isNative && x.program.fromFileOff(Number(m.offset)) >= 0 ? x.program.fmt(x.program.fromFileOff(Number(m.offset))) : '' })) }));
        // What a package, an archive or an installer holds is scanned as well: rules see the files, not their packed bytes
        for (const p of piecesOf(x, left, { containers: true, signal: c.signal })) { c.progress(left.files, 0, p.path); for (const h of yaraScan(rules, p.data, a.timeout * 1000).hits) hits.push({ in: p.path, ...h }); if ((left.files & 15) === 0) await new Promise((q) => setImmediate(q)); }
        return { data: hits.length ? hits : 'no rule matches', limits: [...ruleLimits, ...leftNotes(left), ...r.warnings.map((q) => `compilation warning: ${q}`)] };
      }
      const root = c.session.path(a.path), out: any[] = [], unread: string[] = [], big: string[] = [], inner = newLeft(), w = walkDir(root, a.max), l = w.files;
      let done = 0;
      for (let i = 0; i < l.length; i++) { if (c.signal.aborted) break; c.progress(i, l.length, l[i]); try { const d = readCapped(l[i], 256 << 20), rel = relative(root, l[i]); if (!d) { big.push(rel); continue; } const r = yaraScan(rules, d, a.timeout * 1000); done++; if (r.hits.length) out.push({ file: rel, rules: r.hits.map((h) => h.rule), matches: r.hits.reduce((t, h) => t + h.matches, 0) }); for (const p of contents(d, rel, inner, { containers: true, signal: c.signal })) { const q = yaraScan(rules, p.data, a.timeout * 1000); if (q.hits.length) out.push({ file: `${rel}/${p.path}`, rules: q.hits.map((h) => h.rule), matches: q.hits.reduce((t, h) => t + h.matches, 0) }); } } catch (e: any) { if (e instanceof InputError) throw e; unread.push(relative(root, l[i])); } await new Promise((r) => setImmediate(r)); }
      const left = l.length - done - big.length - unread.length;
      return { data: out.length ? out : 'no match', limits: [...ruleLimits, `${plural(done, 'file')} scanned out of ${l.length}`, ...leftNotes(inner), ...walkLimits(w, a.max), ...(big.length ? [`${plural(big.length, 'file')} over 256 MiB not scanned: ${big.join(', ')}`] : []), ...(unread.length ? [`${plural(unread.length, 'unreadable file')}: ${unread.join(', ')}`] : []), ...(left ? [`scan stopped before the end: ${plural(left, 'file')} not scanned`] : [])] };
    },
  },
  {
    name: 'sigma', group: 'triage', title: 'Sigma rules', desc: 'Offline hunting with Sigma rules (YAML: text, file or folder, for example the SigmaHQ repository) and optional pySigma pipelines (field renaming…), over a log: Windows (EVTX; Splunk or wevtutil XML; evtx_dump, Velociraptor, Winlogbeat, NXLog JSON), Sysmon for Linux, auditd, Kubernetes audit, cloud JSON (AWS CloudTrail, Google Cloud, Azure, Okta, Microsoft 365, GitHub, Bitbucket), Zeek, web server (Apache, Nginx, IIS), proxy (Squid, W3C), key=value (FortiGate) or text; gzip accepted. Matches by rule and level, ATT&CK techniques, example events; rules that do not apply, unsupported ones (aggregations, correlations), sources and fields absent from the log, unread lines: everything is counted and said.',
    input: { target: TARGET, rules: t.str('Sigma rules in YAML'), file: t.str('rule file or folder (.yml, .yaml)'), pipeline: t.strs('pySigma pipelines (YAML files): field renaming, added conditions, source change'), level: t.oneOf(['informational', 'low', 'medium', 'high', 'critical'] as const, 'minimum level', { def: 'informational' }), examples: t.int('events shown per rule', { def: 5 }), max: t.int('maximum number of rule files', { def: 50_000 }) },
    run: async (a, c) => {
      const x = c.target(), rules: SigmaRule[] = [], skipped: { file: string; reason: string }[] = [], limits: string[] = [];
      let pipes: Pipeline[] = [];
      if (a.pipeline?.length) {
        const list = a.pipeline.map((p: string) => { const f = c.session.path(p), text = readTextOrFolder(f, 'Pipeline'); if (text === null) throw new InputError(`A pipeline is a file, not a folder: ${f}`); return { text, file: f.split(/[\\/]/).pop()! }; });
        try { pipes = compilePipelines(list); } catch (e: any) { throw new InputError(`Unreadable pipeline: ${e.message}`); }
      }
      if (a.rules) { const r = compileRules(a.rules, 'text', pipes); rules.push(...r.rules); skipped.push(...r.skipped); }
      let files = 0, notYaml = 0;
      if (a.file) {
        const f = c.session.path(a.file);
        if (!existsSync(f)) throw new InputError(`Not found: ${f}`);
        const dir = statSync(f).isDirectory(), w = dir ? walkDir(f, a.max) : null, l = w ? w.files : [f];
        if (w) limits.push(...walkLimits(w, a.max, 'rule file'));
        for (let i = 0; i < l.length; i++) {
          const q = l[i];
          if ((i & 63) === 63) { if (c.signal.aborted) throw new InputError(`Rule reading stopped (${plural(i, 'file')} out of ${l.length}).`); c.progress(i, l.length, 'Sigma rules'); await new Promise((r) => setImmediate(r)); }
          if (!/\.ya?ml$/i.test(q)) { notYaml++; continue; }
          files++;
          const d = readCapped(q, 16 << 20);
          if (!d) { skipped.push({ file: relative(f, q) || q, reason: 'file over 16 MiB' }); continue; }
          const r = compileRules(d.toString('utf8'), dir ? relative(f, q) : q.split(/[\\/]/).pop()!, pipes);
          rules.push(...r.rules); skipped.push(...r.skipped);
        }
      }
      if (!a.rules && !a.file) throw new InputError('Give rules (YAML text) or file (rule file or folder).');
      const min = LEVELS.indexOf(a.level), kept = rules.filter((r) => LEVELS.indexOf(r.level) >= min);
      let lg: SigmaLog;
      try { lg = sigmaEvents(x.data); } catch (e: any) { throw new InputError(`Log unreadable for Sigma: ${e.message}`); }
      // Event by event: progress (bytes read), control handed back regularly, can be stopped
      const run = sigmaRunner(kept, lg.log, a.examples);
      let n = 0, stopped = false;
      for (const e of lg.events) {
        run.feed(e);
        if ((++n & 1023) === 0) {
          if (c.signal.aborted) { stopped = true; break; }
          c.progress(lg.at.pos, lg.size, `${plural(n, 'event')}`);
          await new Promise((r) => setImmediate(r));
        }
      }
      const res = run.done();
      if (stopped) limits.push(`scan stopped: ${plural(n, 'event')} read, about ${Math.floor((lg.at.pos / Math.max(1, lg.size)) * 100)}% of the log; the rest was not examined`);
      const order = (h: { rule: SigmaRule; count: number }) => LEVELS.indexOf(h.rule.level) * 1e9 + h.count;
      const alerts = res.hits.sort((p, q) => order(q) - order(p)).map((h) => ({
        level: h.rule.level, title: h.rule.title, ...(h.rule.id ? { id: h.rule.id } : {}), events: h.count,
        techniques: [...new Set(h.rule.tags.map((t2) => t2.match(/^attack\.(t\d{4}(?:\.\d{3})?)$/i)?.[1].toUpperCase()).filter(Boolean))],
        ...(h.rule.status ? { status: h.rule.status } : {}), rule: slash(h.rule.file),
        examples: h.events.map((e) => { const fields = shownFields(e, h.rule.fields), n = Object.keys(fields).length; return { ref: e.ref, ...(e.time ? { date: e.time } : {}), ...(n ? { fields } : {}), ...(!n && e.text ? { text: e.text.join('\n') } : {}) }; }),
      }));
      const reasons: Record<string, number> = {};
      for (const n of res.notApplicable) reasons[n.reason] = (reasons[n.reason] ?? 0) + 1;
      const empty = res.emptySources.reduce((s, e) => s + e.rules, 0), unread = Object.entries(lg.skipped), nocf = Object.values(res.noCommonField).reduce((s, n) => s + n, 0);
      if (unread.length) limits.push(`parts of the log not read: ${unread.map(([k, v]) => `${v} ${k}`).join('; ')}`);
      if (empty) limits.push(`${plural(empty, 'rule')} applied without any event from their source in this log (detail: rules.sources_absent_from_log): their silence proves nothing`);
      if (nocf) limits.push(`${plural(nocf, 'rule')} found none of the fields they read in this log of unrecognized origin: not evaluated (detail: rules.no_field_in_common_with_log)`);
      if (res.stopped.length) limits.push(`${plural(res.stopped.length, 'rule')} ran past ${duration(res.budgetMs)} on some events (a regular expression backtracking without end on a long field; setting regex_ms): those events counted as not matching, and after ${SIGMA_MAX_STOPS} stops a rule is no longer evaluated on the rest of the log (detail: rules.stopped)`);
      return {
        data: {
          log: { format: lg.format, events: res.scanned, ...(Object.keys(lg.shapes).length ? { shapes: lg.shapes } : {}), ...(unread.length ? { unread: lg.skipped } : {}), ...(lg.notes.length ? { notes: lg.notes } : {}) },
          rules: { read: rules.length, kept_by_level: kept.length, applied: kept.length - res.notApplicable.length - res.unsupported.length, ...(files ? { files: files } : {}), ...(notYaml ? { ignored_non_yaml_files: notYaml } : {}),
            ...(pipes.length ? { pipelines: pipes.map((p) => ({ name: p.name, file: p.file, priority: p.priority, transformations: p.items.length, ...(p.notes.length ? { notes: p.notes } : {}) })), transformed_by_pipeline: rules.filter((r) => r.piped?.length).length } : {}),
            not_applicable_to_this_log: res.notApplicable.length, ...(res.notApplicable.length ? { reasons: reasons } : {}),
            unsupported: res.unsupported.length, ...(res.unsupported.length ? { detail: res.unsupported.map((r) => ({ rule: r.title, reason: r.unsupported, file: slash(r.file) })) } : {}),
            ...(empty ? { applied_without_events_from_their_source: empty, sources_absent_from_log: Object.fromEntries(res.emptySources.map((s) => [s.source, s.rules])) } : {}),
            ...(nocf ? { no_field_in_common_with_log: res.noCommonField } : {}),
            ...(Object.keys(res.missingFields).length ? { fields_absent_from_log: res.missingFields } : {}),
            ...(res.stopped.length ? { stopped: res.stopped.map((s) => ({ rule: s.rule.title, file: slash(s.rule.file), stops: s.stops, first_event: s.first, ...(s.unevaluated ? { events_not_evaluated: s.unevaluated } : {}) })) } : {}),
            ...(skipped.length ? { unread_documents: skipped.map((s) => ({ file: slash(s.file), reason: s.reason })) } : {}) },
          alerts: alerts.length ? alerts : 'no applicable rule matches',
        },
        limits,
        next: alerts.length ? ['iocs', 'windows_artifact'] : undefined,
      };
    },
  },
  { name: 'crypto', group: 'triage', title: 'Cryptography', core: true, desc: 'Encryption, hash, checksum, encoding and compression constants, with the functions that use them.', input: { target: TARGET }, run: (_a, c) => { const x = c.target(), left = newLeft(), box = isBox(x), l: any[] = (box ? [] : findCrypto(x)).map((h) => ({ constant: h.name, family: h.family, address: h.addr >= 0 && x.isNative ? x.program.fmt(h.addr) : '', offset: '0x' + h.off.toString(16), form: h.how, functions: h.funcs }));
    if (box) for (const p of piecesOf(x, left, { skip: MEDIA, signal: c.signal })) { c.progress(left.files, 0, p.path); for (const h of findCrypto({ data: p.data, isNative: false } as Target)) l.push({ file: p.path, constant: h.name, family: h.family, offset: '0x' + h.off.toString(16), form: h.how }); }
    return { data: l.length ? (l.length > 2000 ? cutList(l, 2000) : l) : 'no known constant', limits: leftNotes(left), next: box && l.length ? ['unpack action=open path=<file>, then crypto: the functions that use them'] : undefined }; } },
  { name: 'triage', group: 'triage', title: 'Triage', core: true, desc: 'First look at a binary: compiler, packer, capabilities (network, files, processes, registry…) with the functions involved and the MITRE ATT&CK techniques they point to.', input: { target: TARGET, family: t.str('capability family') }, run: (a, c) => { const x = c.target(); if (isBox(x)) { const b = boxSummary(x, c.signal), left = newLeft(), sec = findSecrets(texts(x, left, c.signal)); return { data: { identity: `${x.ident.type} — ${x.ident.desc}`, entropy: entropy(x.data), contents: b.data, ...(sec.length ? { secrets: sec.slice(0, 20) } : {}) }, limits: [...b.limits, ...(sec.length > 20 ? [`${plural(sec.length, 'apparent secret')}: the first 20 are shown (secrets)`] : [])], next: [...(b.data.code?.length ? [`unpack action=open path=${b.data.code[0].file}`] : ['unpack']), 'iocs', 'secrets', 'report'] }; } const caps = capabilities(x).filter((k) => !a.family || k.family === a.family); return { data: { identity: `${x.ident.type} — ${x.ident.desc}`, entropy: entropy(x.data), compilers: findCompilers(x), packers: findPackers(x), capabilities: caps, ...(caps.length ? { attack_techniques: attackSummary(caps) } : {}) }, limits: caps.some((k) => k.attack.length) ? ['ATT&CK techniques: static clues (imported APIs, strings), to be confirmed by code analysis'] : [], next: ['crypto', 'api_hashes', 'strings kind=url', 'report'] }; } },
  { name: 'secrets', group: 'security', title: 'Leftover secrets', desc: 'Looks for secrets left in a file (private keys, tokens, passwords) so they can be removed; values masked. Accepts a folder.', input: { target: TARGET, path: t.str('folder'), max: t.int('maximum number of files', { def: 3000 }) }, run: async (a, c) => { if (!a.path) { const left = newLeft(), l = findSecrets(texts(c.target(), left, c.signal)); return { data: l.length ? l : 'no recognized secret', limits: leftNotes(left) }; } const root = c.session.path(a.path), out: any[] = [], big: string[] = [], unread: string[] = [], inner = newLeft(), w = walkDir(root, a.max), l = w.files; let done = 0; for (let i = 0; i < l.length; i++) { if (c.signal.aborted) break; c.progress(i, l.length, l[i]); try { const b = readCapped(l[i], 256 << 20); if (!b) { big.push(relative(root, l[i])); continue; } const rel = relative(root, l[i]); for (const s of findSecrets((function* () { for (const q of scanStrings(b, { min: 8 })) yield { text: q.text, where: `${rel}:0x${q.off.toString(16)}` }; for (const p of contents(b, rel, inner, { skip: MEDIA, signal: c.signal })) for (const q of scanStrings(p.data, { min: 8 })) yield { text: q.text, where: `${rel}/${p.path}:0x${q.off.toString(16)}` }; })())) out.push(s); done++; } catch { unread.push(relative(root, l[i])); } if (i % 50 === 0) await new Promise((r) => setImmediate(r)); } const left = l.length - done - big.length - unread.length; return { data: out.length ? out : 'no recognized secret', limits: [`${plural(done, 'file')} scanned out of ${l.length}`, ...leftNotes(inner), ...walkLimits(w, a.max), ...(left ? [`scan stopped before the end: ${plural(left, 'file')} not scanned`] : []), ...(big.length ? [`${plural(big.length, 'file')} over 256 MiB not examined: ${big.join(', ')}`] : []), ...(unread.length ? [`${plural(unread.length, 'unreadable file')}: ${unread.join(', ')}`] : [])] }; } },
  {
    name: 'report', group: 'workflow', title: 'Full report', core: true, slow: true, desc: 'Complete automatic analysis: identity, structure, protections, compiler, symbols, functions, capabilities, cryptography, strings, annotations. Text, Markdown or standalone HTML page (out).',
    input: { target: TARGET, format: t.oneOf(['text', 'markdown', 'html', 'json'] as const, 'format', { def: 'text' }), out: t.str('output file (must not exist)'), sections: t.strs('sections to keep') },
    run: async (a, c) => {
      const x = c.target();
      let r = await buildReport(x, c, reg);
      if (a.sections?.length) r = Object.fromEntries(Object.entries(r).filter(([k]) => a.sections.some((s: string) => k.includes(s))));
      const body = a.format === 'html' ? html(x, r) : a.format === 'markdown' ? markdown(x, r) : a.format === 'json' ? JSON.stringify(r, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), 1) : render(r);
      if (a.out) { c.session.need('write', 'writing the report'); const f = c.session.path(a.out); if (existsSync(f)) throw new InputError(`“${f}” already exists.`); writeNew(f, body); return { data: { file: f, bytes: Buffer.byteLength(body), sections: Object.keys(r) } }; }
      return a.format === 'text' ? { text: body, data: r } : { text: body };
    },
  },
  {
    name: 'protobuf_schemas', group: 'network', title: 'Protobuf schemas', desc: 'Recovers the original .proto files (FileDescriptorProto) from any binary, APK, JAR or Go/C++/Python archive, and writes them back out.',
    input: { target: TARGET, out: t.str('output folder (must not exist)'), filter: t.str('regex on the name') },
    run: async (a, c) => {
      const x = c.target(), f = rx(a.filter), chunks: Buffer[] = [x.data], left = newLeft();
      for (const p of piecesOf(x, left, { skip: MEDIA, signal: c.signal })) if (/\.(dex|so|class|bin|pb|desc|dylib|dll|exe|js|py|pyc|binpb|protoset)$/i.test(p.path) || /^(native|managed|mobile|unknown)$/.test(p.ident.category)) chunks.push(p.data);
      const list = descriptors(chunks, (b) => { try { return gunzipSync(b, { maxOutputLength: 1 << 24 }); } catch { return null; } }).filter((d) => !f || f.test(d.name));
      if (!list.length) return { data: 'no protobuf descriptor found', limits: leftNotes(left) };
      if (a.out) { c.session.need('write', 'the export'); const { mkdirSync } = await import('node:fs'), { dirname } = await import('node:path'); const dir = c.session.path(a.out); if (existsSync(dir)) throw new InputError(`“${dir}” already exists.`); for (const d of list) { const p = join(dir, d.name.replace(/\.\.+/g, '_').replace(/[<>:"|?*]/g, '_')); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, protoSource(d)); } return { data: { folder: dir, files: list.map((d) => d.name) } }; }
      return { text: list.map((d) => `// ===== ${d.name}\n${protoSource(d)}`).join('\n'), limits: leftNotes(left) };
    },
  },
  {
    name: 'batch', group: 'workflow', title: 'Batch processing', slow: true, desc: 'Applies a tool to every file of a folder (optional filter) and gathers the results.',
    input: { path: t.req('folder'), tool: t.req('tool'), args: t.any('tool arguments'), filter: t.str('regex on the path'), max: t.int('maximum number of files', { def: 200, max: 10000 }), chars: t.int('characters kept per file', { def: 600 }) },
    run: async (a, c) => {
      const tool = reg.get(a.tool), root = c.session.path(a.path), f = rx(a.filter), out: any[] = [];
      if (!tool.input.target) throw new InputError(`“${a.tool}” does not apply to a file.`);
      if (tool.perm) c.session.need(tool.perm, `“${tool.title}”`);
      // The cap applies to the files kept by the filter: “max” files processed, and it says if any are left
      const w = walkDir(root, a.max, f ? (q) => f.test(q) : undefined), files = w.files, args = typeof a.args === 'string' ? JSON.parse(a.args) : a.args ?? {};
      let cut = 0;
      for (let i = 0; i < files.length; i++) {
        if (c.signal.aborted) break;
        c.progress(i, files.length, relative(root, files[i]));
        try { const r = await reg.call(a.tool, { ...args, target: files[i] }, c.session, { signal: c.signal, raw: true }), txt = reg.format(r, a.chars / 3).text; if (txt.length > a.chars) cut++; out.push({ file: relative(root, files[i]), result: txt.slice(0, a.chars) }); } catch (e: any) { out.push({ file: relative(root, files[i]), error: e.message }); }
        const cur = [...c.session.targets.values()].find((t2) => t2.path === files[i]);
        if (cur) c.session.close(cur.id);
        await new Promise((r) => setImmediate(r));
      }
      return { data: out, limits: [`${plural(out.length, 'file')} processed out of ${files.length}${f ? ' kept by the filter' : ''}`, ...walkLimits(w, a.max), ...(cut ? [`${plural(cut, 'result')} cut at ${plural(a.chars, 'character')} (chars parameter)`] : []), ...(out.length < files.length ? [`processing stopped before the end: ${plural(files.length - out.length, 'file')} not processed`] : [])] };
    },
  },
  {
    name: 'job', group: 'workflow', title: 'Background job', desc: 'Runs a long tool in the background (start), follows its progress (status), reads the result (result), cancels it (cancel) or lists the jobs.',
    input: { action: t.oneOf(['start', 'status', 'result', 'cancel', 'list'] as const, 'action', { def: 'list' }), tool: t.str('tool (start)'), args: t.any('arguments (start)'), id: t.str('job'), wait: t.int('seconds to wait (status, result)', { def: 0, max: 300 }) },
    run: async (a, c) => {
      const jobs = c.session.jobs, show = (j: Job) => ({ id: j.id, tool: j.title, state: j.status, progress: j.total ? `${j.done}/${j.total}` : '', message: j.message.slice(0, 80), duration_s: Math.round(((j.ended ?? Date.now()) - j.started) / 1000), error: j.error });
      if (a.action === 'list') return { data: jobs.size ? [...jobs.values()].map(show) : 'no job', noEvidence: true };
      if (a.action === 'start') {
        if (!a.tool) throw new InputError('Give tool.');
        const tool = reg.get(a.tool);
        if (tool.perm) c.session.need(tool.perm, `“${tool.title}”`);
        const j: Job = { id: `j${jobs.size + 1}`, title: a.tool, status: 'running', done: 0, total: 0, message: '', started: Date.now(), abort: new AbortController() };
        jobs.set(j.id, j);
        const args = typeof a.args === 'string' ? JSON.parse(a.args) : a.args ?? {};
        if (tool.input.target && !args.target && c.session.current) args.target = c.session.current.id;
        void reg.call(a.tool, args, c.session, { signal: j.abort.signal, progress: (d, n, m) => { j.done = d; j.total = n; j.message = m; } }).then((r) => { j.status = 'done'; j.result = r; j.ended = Date.now(); }, (e) => { j.status = j.abort.signal.aborted ? 'cancelled' : 'failed'; j.error = e.message; j.ended = Date.now(); });
        await new Promise((r) => setTimeout(r, 30));
        return { data: show(j), next: [`job action=status id=${j.id}`], noEvidence: true };
      }
      const j = jobs.get(a.id ?? [...jobs.keys()].pop() ?? '');
      if (!j) throw new InputError('Unknown job (job action=list).');
      if (a.action === 'cancel') { j.abort.abort(); return { data: show(j), noEvidence: true }; }
      const end = Date.now() + a.wait * 1000;
      while (j.status === 'running' && Date.now() < end && !c.signal.aborted) await new Promise((r) => setTimeout(r, 150));
      if (a.action === 'status' || j.status === 'running') return { data: show(j), noEvidence: true };
      if (!j.result) throw new InputError(j.error ?? 'No result.');
      return { text: reg.format(j.result).text, noEvidence: true };
    },
  },
  {
    name: 'explain', group: 'workflow', title: 'Plain-language explanation', core: true, slow: true,
    desc: 'Explains a file in plain language, for a non-specialist: what it is, who signed it, what it can do (and the matching MITRE ATT&CK techniques), who it talks to, what it embeds, which protections it lacks, and an attention level justified by named clues (never a proof). Programs for every system, Android applications, scripts, archives.',
    input: { target: TARGET },
    run: async (_a, c) => explainTarget(c.target(), c, reg),
  },
  { name: 'guide', group: 'workflow', title: 'How to proceed', desc: 'What to do with this target: the recommended sequence of tools for its type.', input: { target: TARGET }, run: (_a, c) => { const x = c.target(), T: Record<string, string[]> = { native: ['triage', 'inspect', 'hardening', 'symbols', 'functions sort=size', 'strings kind=url', 'crypto', 'classes', 'decompile func=…', 'xrefs at=…', 'emulate func=…', 'diff other=…', 'report'], rust: ['rust_info', 'rust_functions', 'rust_decompile func=…', 'rust_project out=…'], go: ['go', 'go view=packages', 'go view=types', 'functions filter=main'], dotnet: ['dotnet', 'dotnet view=types', 'dotnet view=type name=…', 'dotnet view=export out=…'], java: ['java', 'java view=classes', 'java view=class name=…', 'java view=export out=…'], android: ['android', 'android view=manifest', 'android view=signature', 'android view=class name=…', 'android view=jni', 'protobuf_schemas', 'secrets'], ios: ['ios', 'ios view=open', 'classes', 'secrets'], archive: ['unpack', 'unpack action=open path=…', 'extract_firmware out=…', 'scan_embedded'], js: ['js', 'js view=modules', 'js view=routes', 'js view=deobfuscate', 'secrets'], model: ['model', 'model view=layers', 'model view=tensors', 'model view=code', 'model view=source (pickle, PyTorch)'], other: ['identify', 'decode', 'strings', 'scan_embedded', 'yara rules=…'] }; const l: string[] = []; if (x.isNative) { l.push(...T.native); const b = x.data; if (b.includes('/rustc/')) l.push(...T.rust); if (b.includes('Go build') || b.includes('.gopclntab')) l.push(...T.go); } else l.push(...(T[({ dotnet: 'dotnet', jar: 'java', war: 'java', class: 'java', apk: 'android', dex: 'android', ipa: 'ios', js: 'js', ts: 'js' } as any)[x.ident.type] ?? (x.ident.category === 'model' || x.ident.type === 'pickle' ? 'model' : ['archive', 'firmware', 'filesystem'].includes(x.ident.category) ? 'archive' : 'other')] ?? T.other)); const first: Record<string, string[]> = { esp: ['firmware'], md: ['decode', 'unpack'], n64: ['decode', 'unpack'], nds: ['decode', 'unpack'], xar: ['package'], uefi: ['uefi'], uefifv: ['uefi'], labview: ['decode', 'unpack'] }; if (first[x.ident.type]) l.unshift(...first[x.ident.type].filter((q) => !l.includes(q))); if (x.isNative && denoAt(x.data) >= 0) l.unshift('decode', 'unpack'); return { data: { target: `${x.name} — ${x.ident.desc}`, steps: l, groups: Object.entries(GROUPS).map(([k, v]) => `${k}: ${v}`) }, noEvidence: true }; } },
];
