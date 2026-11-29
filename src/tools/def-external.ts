// Outils externes, sessions interactives, fédération MCP, navigateur et appareils.
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, basename } from 'node:path';
import { t, InputError, closest } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { CATALOG, locate, installCommand, clearLocate, type Ext } from '../external/catalog.ts';
import { run, Repl, type RunResult } from '../external/process.ts';
import { client, remotes, saveRemotes, PRESETS, opened, closeClients, type Remote } from '../external/mcpclient.ts';
import { cdpHar, cdpScenario, cdpWebMcp, cdpEnvironment, cdpScripts, cdpModules, STEPS } from '../external/scenario.ts';
import { winUi, uiDiff, uiLine } from '../external/winui.ts';
import { cdpTargets, cdpPage, cdpObserve, cdpCoverage, cdpListeners, cdpScreenshot, cdpSource, cdpEval, cdpStorage, type CdpTarget } from '../external/cdp.ts';
import { writeNew } from '../util/write.ts';

const ext = (id: string): Ext => { const e = CATALOG.find((x) => x.id === id || x.bin.includes(id) || x.name.toLowerCase() === id.toLowerCase()); if (!e) { const c = closest(id, CATALOG.map((x) => x.id), 3); throw new InputError(`Outil externe inconnu « ${id} »${c ? `. Vouliez-vous dire « ${c} » ?` : ''}`); } return e; };
const show = (r: RunResult): string => [r.out.trim(), r.err.trim() && `--- erreurs ---\n${r.err.trim()}`, r.timedOut ? '[arrêté : délai dépassé]' : r.code ? `[code de sortie ${r.code}]` : '', r.cut ? '[sortie coupée]' : ''].filter(Boolean).join('\n') || '(aucune sortie)';
/** Chemin d'un fichier réel pour la cible (une cible en mémoire est écrite dans un dossier temporaire). */
function realPath(c: Ctx): string {
  const x = c.target();
  if (!x.virtual && existsSync(x.path)) return x.path;
  const d = mkdtempSync(join(tmpdir(), 'revelix-')), f = join(d, basename(x.name).replace(/[^\w.-]/g, '_') || 'cible.bin');
  writeFileSync(f, x.data);
  return f;
}
const repls = new Map<string, Repl>();
let replN = 0;
process.on('exit', () => { for (const r of repls.values()) { try { r.proc.kill('SIGKILL'); } catch { /* arrêté */ } } closeClients(); });

async function cdpPick(a: any): Promise<CdpTarget> {
  const l = (await cdpTargets(a.port)).filter((x) => x.ws), q = String(a.page ?? '');
  if (!l.length) throw new InputError('Aucune page ouverte.');
  if (!q) return l.find((x) => x.type === 'page') ?? l[0];
  const hit = l.find((x) => x.id === q) ?? l.find((x) => (x.title + ' ' + x.url).toLowerCase().includes(q.toLowerCase()));
  if (!hit) throw new InputError(`Page introuvable : ${q}. Pages : ${l.map((x) => x.title || x.url).slice(0, 10).join(' | ')}`);
  return hit;
}
async function adb(c: Ctx, args: string[], o: { serial?: string; timeoutMs?: number; max?: number } = {}): Promise<string> {
  const f = locate(ext('adb'));
  if (!f) throw new InputError(`adb est introuvable. Installation : ${installCommand(ext('adb'))?.join(' ') ?? ext('adb').url}`);
  const r = await run(f, [...(o.serial ? ['-s', o.serial] : []), ...args], { signal: c.signal, timeoutMs: o.timeoutMs ?? 30_000, max: o.max });
  if (r.code && !r.out.trim()) throw new InputError(r.err.trim() || `adb a échoué (code ${r.code})`);
  return r.out;
}
const q1 = (s: string) => { if (!/^[\w./:@=+,-]+$/.test(s)) throw new InputError(`Valeur refusée : ${s}`); return s; };

export const externalTools: Tool[] = [
  {
    name: 'external', group: 'external', title: 'Logiciels externes', desc: `Catalogue de ${CATALOG.length} logiciels de rétro-ingénierie (Ghidra, IDA, rizin, x64dbg, Frida, jadx, Wireshark, Volatility…) : présence, équivalent intégré, commande d’installation.`,
    input: { filter: t.str('nom, catégorie ou mot-clé'), installed: t.bool('seulement ceux présents', { def: false }), tool: t.str('détail d’un logiciel') },
    run: (a) => {
      if (a.tool) { const e = ext(a.tool), p = locate(e); return { data: { id: e.id, nom: e.name, categorie: e.cat, role: e.what, site: e.url, libre: e.free, present: p ?? 'non', equivalent_integre: e.builtin ?? 'aucun', installation: installCommand(e)?.join(' ') ?? `voir ${e.url}`, modeles: e.run ? Object.entries(e.run).map(([k, v]) => `${k} : ${v.join(' ')}`) : 'aucun', console: !!e.repl }, next: p ? ['external_run', ...(e.repl ? ['console'] : [])] : ['external_install'] }; }
      const f = a.filter?.toLowerCase();
      const l = CATALOG.filter((e) => !f || `${e.id} ${e.name} ${e.cat} ${e.what}`.toLowerCase().includes(f)).map((e) => ({ e, p: locate(e) })).filter((x) => !a.installed || x.p);
      return { data: l.map(({ e, p }) => ({ id: e.id, nom: e.name, categorie: e.cat, role: e.what, present: p ? 'oui' : e.bin.length ? 'non' : 'bibliothèque', integre: e.builtin ?? '' })), limits: [`${l.filter((x) => x.p).length} présent(s) sur ${l.length}`] };
    },
  },
  {
    name: 'external_install', group: 'external', title: 'Installer un logiciel', perm: 'exec', writes: true, slow: true, desc: 'Installe un logiciel du catalogue par le gestionnaire de paquets. Sans confirm=true, montre seulement la commande.',
    input: { tool: t.req('identifiant du catalogue'), confirm: t.bool('lancer réellement l’installation', { def: false }) },
    run: async (a, c) => {
      const e = ext(a.tool), cmd = installCommand(e);
      if (!cmd) return { data: { remarque: `Pas d’installation automatique pour ${e.name} : ${e.url}` } };
      if (!a.confirm) return { data: { commande: cmd.join(' '), remarque: 'Relancer avec confirm=true pour l’exécuter.' } };
      c.session.need('network', 'l’installation');
      const r = await run(cmd[0], cmd.slice(1), { signal: c.signal, timeoutMs: 900_000 });
      clearLocate();
      return { text: `${cmd.join(' ')}\n${show(r)}\nprésent : ${locate(e) ?? 'non trouvé dans le PATH (rouvrir le terminal peut être nécessaire)'}` };
    },
  },
  {
    name: 'external_run', group: 'external', title: 'Lancer un logiciel externe', perm: 'exec', slow: true, desc: 'Lance un logiciel du catalogue sur la cible, avec un modèle prêt (preset) ou des arguments ({in} = cible, {out} = dossier de sortie). Sans shell.',
    input: { tool: t.req('identifiant du catalogue'), target: TARGET, preset: t.str('modèle d’arguments (voir external tool=…)'), args: t.strs('arguments'), program: t.str('autre exécutable du même logiciel, ex. frida-ps'), out: t.str('dossier ou fichier de sortie'), timeout: t.int('secondes', { def: 300 }) },
    run: async (a, c) => {
      const e = ext(a.tool);
      if (a.program && !e.bin.includes(a.program)) throw new InputError(`Exécutables possibles : ${e.bin.join(', ')}`);
      const f = locate(e, a.program);
      if (!f) throw new InputError(`${e.name} n’est pas installé. Installation : ${installCommand(e)?.join(' ') ?? e.url}${e.builtin ? `. Équivalent intégré : ${e.builtin}` : ''}`);
      const tpl = a.preset ? e.run?.[a.preset] : a.args;
      if (!tpl) throw new InputError(a.preset ? `Modèles de ${e.name} : ${Object.keys(e.run ?? {}).join(', ') || 'aucun'}` : 'Indiquez preset ou args.');
      const out = a.out ? c.session.path(a.out) : tpl.some((x: string) => x.includes('{out}')) ? join(mkdtempSync(join(tmpdir(), 'revelix-')), 'sortie') : '';
      if (a.out) c.session.need('write', 'la sortie de l’outil');
      const args = tpl.map((x: string) => x.replaceAll('{in}', x.includes('{in}') ? realPath(c) : '').replaceAll('{out}', out));
      c.progress(0, 1, `${e.name} en cours`);
      const r = await run(f, args, { signal: c.signal, timeoutMs: a.timeout * 1000 });
      const files = out && existsSync(out) ? (statSync(out).isDirectory() ? readdirSync(out, { recursive: true }).slice(0, 60).join('\n') : out) : '';
      return { text: `$ ${basename(f)} ${args.join(' ')}\n${show(r)}${files ? `\n--- sortie : ${out} ---\n${files}` : ''}` };
    },
  },
  {
    name: 'console', group: 'runtime', title: 'Console interactive', perm: 'exec', desc: 'Session durable avec un débogueur ou un outil en ligne de commande (gdb, lldb, cdb, rizin, radare2, frida, adb shell…) : start, send, read, list, close.',
    input: { action: t.oneOf(['start', 'send', 'read', 'list', 'close'], 'action', { def: 'list' }), tool: t.str('logiciel du catalogue (start)'), program: t.str('autre exécutable du même logiciel'), target: TARGET, args: t.strs('arguments ({in} = cible) ; sinon ceux par défaut'), id: t.str('session (send, read, close)'), command: t.str('commande à envoyer'), wait: t.int('attente en ms après la dernière sortie', { def: 1500 }) },
    run: async (a, c) => {
      if (a.action === 'list') return { data: repls.size ? [...repls.values()].map((r) => ({ id: r.id, outil: r.name, etat: r.closed ? `terminé (${r.code})` : 'ouvert', depuis_s: Math.round((Date.now() - r.started) / 1000) })) : 'aucune session' };
      if (a.action === 'start') {
        if (!a.tool) throw new InputError('Indiquez tool.');
        const e = ext(a.tool), f = locate(e, a.program);
        if (!f) throw new InputError(`${e.name} n’est pas installé. Installation : ${installCommand(e)?.join(' ') ?? e.url}`);
        const tpl: string[] = a.args ?? e.repl ?? [];
        const args = tpl.map((x) => (x.includes('{in}') ? x.replaceAll('{in}', realPath(c)) : x));
        const r = new Repl(`c${++replN}`, e.name, f, args);
        repls.set(r.id, r);
        const text = await r.send(a.command ?? '', a.wait);
        return { text: `session ${r.id} (${e.name})\n${text || '(prête)'}` };
      }
      const r = repls.get(a.id ?? [...repls.keys()].pop() ?? '');
      if (!r) throw new InputError('Session inconnue (console action=list).');
      if (a.action === 'close') { r.close(); repls.delete(r.id); return { data: { fermee: r.id } }; }
      if (a.action === 'read') return { text: r.buf.slice(-20_000) };
      if (a.command === undefined) throw new InputError('Indiquez command.');
      return { text: (await r.send(a.command, a.wait)) || '(aucune sortie)' };
    },
  },
  {
    name: 'federate', group: 'external', title: 'Fédération MCP', desc: 'Monte d’autres serveurs MCP (REA d’origine, IDA, Chrome DevTools, Playwright…) : presets, add, list, tools, call, remove, close.',
    input: { action: t.oneOf(['presets', 'list', 'add', 'remove', 'tools', 'call', 'close'], 'action', { def: 'list' }), server: t.str('nom du serveur'), command: t.str('commande (add)'), args: t.strs('arguments de la commande (add)'), url: t.str('adresse HTTP (add)'), tool: t.str('outil distant (call)'), input: t.any('arguments de l’outil distant (call)'), filter: t.str('filtre (tools)'), schema: t.bool('montrer les paramètres (tools)', { def: false }), timeout: t.int('secondes', { def: 300 }) },
    run: async (a, c) => {
      if (a.action === 'presets') return { data: PRESETS.map((r) => ({ nom: r.name, commande: `${r.command} ${(r.args ?? []).join(' ')}`, role: r.note })), next: ['federate action=add server=rea'] };
      const l = remotes();
      if (a.action === 'list') return { data: l.length ? l.map((r) => ({ nom: r.name, acces: r.url ?? `${r.command} ${(r.args ?? []).join(' ')}`, connecte: opened().some((o) => o.r.name === r.name && o.alive) })) : 'aucun serveur ajouté (federate action=presets)' };
      if (a.action === 'close') { closeClients(); return { data: 'connexions fermées' }; }
      if (!a.server) throw new InputError('Indiquez server.');
      if (a.action === 'add') {
        const p = PRESETS.find((x) => x.name === a.server);
        const r: Remote = a.url ? { name: a.server, url: a.url } : a.command ? { name: a.server, command: a.command, args: a.args ?? [] } : p ?? (() => { throw new InputError('Indiquez command ou url.'); })();
        if (r.url && !/^https?:\/\//.test(r.url)) throw new InputError('url doit commencer par http:// ou https://');
        c.session.need('write', 'l’ajout d’un serveur');
        saveRemotes([...l.filter((x) => x.name !== a.server), r]);
        return { data: { ajoute: r.name }, next: [`federate action=tools server=${r.name}`] };
      }
      if (a.action === 'remove') { saveRemotes(l.filter((x) => x.name !== a.server)); return { data: { retire: a.server } }; }
      const r = l.find((x) => x.name === a.server);
      if (!r) throw new InputError(`Serveur inconnu « ${a.server} ».${PRESETS.some((p) => p.name === a.server) ? ` Ajoutez-le : federate action=add server=${a.server}` : ''}`);
      c.session.need(r.url ? 'network' : 'exec', `le serveur « ${r.name} »`);
      c.progress(0, 1, `connexion à ${r.name}`);
      const k = await client(a.server);
      if (a.action === 'tools') {
        const f = a.filter?.toLowerCase(), ts = k.tools.filter((x) => !f || `${x.name} ${x.description ?? ''}`.toLowerCase().includes(f));
        return { text: `${k.info?.serverInfo?.name ?? r.name} ${k.info?.serverInfo?.version ?? ''} — ${ts.length} outil(s) sur ${k.tools.length}\n${ts.map((x) => `${x.name} — ${String(x.description ?? '').split('\n')[0].slice(0, a.schema ? 400 : 140)}${a.schema ? `\n    ${JSON.stringify(x.inputSchema?.properties ?? {})}` : ''}`).join('\n')}` };
      }
      if (!a.tool) throw new InputError('Indiquez tool.');
      const input = typeof a.input === 'string' ? JSON.parse(a.input) : a.input ?? {};
      const o = await k.call(a.tool, input, a.timeout * 1000);
      return { text: `${o.isError ? '[erreur du serveur distant] ' : ''}${o.text}`, image: o.image };
    },
  },
  {
    name: 'browser', group: 'runtime', title: 'Navigateur et Electron', perm: 'network', desc: 'Observe ou pilote Chrome, Edge, Electron ou Node.js en marche (protocole DevTools, port local) : pages, scripts, réseau, export HAR, console, stockage, écouteurs, couverture, capture, scénario d’étapes, outils WebMCP, environnement, modules, rapprochement avec des fichiers, évaluation.',
    input: { port: t.int('port de débogage', { def: 9222 }), action: t.oneOf(['pages', 'inspect', 'observe', 'har', 'scenario', 'coverage', 'listeners', 'screenshot', 'source', 'storage', 'webmcp', 'environment', 'modules', 'reconcile', 'eval'], 'action', { def: 'pages' }), page: t.str('page : identifiant, titre ou adresse'), seconds: t.int('durée d’observation', { def: 8, min: 1, max: 300 }), reload: t.bool('recharger la page (observe, har)', { def: false }), bodies: t.bool('garder le contenu des réponses (har)', { def: false }), steps: t.any(`scenario : étapes, ex. [{"do":"goto","url":"…"},{"do":"click","selector":"#ok"},{"do":"snapshot"}] — ${STEPS}`), selector: t.str('sélecteur CSS (listeners)', { def: 'document' }), match: t.str('regex sur l’adresse du script (source, reconcile)', { def: '.' }), dir: t.str('dossier des fichiers attendus (reconcile)'), expression: t.str('expression JavaScript (eval)'), out: t.str('dossier (source) ou fichier à créer (har, environment, scenario : HAR)'), full: t.bool('page entière (screenshot)', { def: false }) },
    run: async (a, c) => {
      if (a.action === 'pages') return { data: (await cdpTargets(a.port)).map((x) => ({ id: x.id, type: x.type, titre: x.title, url: x.url })) };
      const p = await cdpPick(a);
      const save = (what: string, body: string): string => { c.session.need('write', what); const f = c.session.path(a.out!); if (existsSync(f)) throw new InputError(`« ${f} » existe déjà.`); writeNew(f, body); return f; };
      switch (a.action) {
        case 'inspect': return { data: await cdpPage(p) };
        case 'observe': return { data: await cdpObserve(p, a.seconds, c.signal, a.reload) };
        case 'har': { const h = await cdpHar(p, a.seconds, a.reload, a.bodies, c.signal); if (a.out) return { data: { fichier: save('la capture HAR', JSON.stringify(h, null, 1)), requetes: h.log.entries.length }, next: ['har', 'endpoints capture=…'] }; return { data: { requetes: h.log.entries.length, liste: h.log.entries.map((e: any) => ({ methode: e.request.method, url: e.request.url.slice(0, 200), statut: e.response.status, type: e._resourceType, octets: e.response.content.size, ms: e.time })) } }; }
        case 'scenario': {
          const st = Array.isArray(a.steps) ? a.steps : typeof a.steps === 'string' ? (() => { try { return JSON.parse(a.steps); } catch { throw new InputError('« steps » doit être un tableau JSON.'); } })() : null;
          if (!Array.isArray(st) || !st.length) throw new InputError(`Indiquez « steps ». Étapes possibles : ${STEPS}`);
          c.session.need('exec', 'le pilotage du navigateur');
          const r = await cdpScenario(p, st, c.signal, !!a.out);
          return { data: { etapes: r.steps, ...(r.har ? { fichier_har: save('la capture HAR', JSON.stringify(r.har, null, 1)) } : {}) }, ...(r.images.length ? { image: { mime: 'image/png', data: r.images[r.images.length - 1].data } } : {}) };
        }
        case 'coverage': return { data: await cdpCoverage(p, a.seconds, c.signal) };
        case 'listeners': return { data: await cdpListeners(p, a.selector) };
        case 'screenshot': return { text: `${p.title} — ${p.url}`, image: await cdpScreenshot(p, a.full) };
        case 'storage': return { data: await cdpStorage(p) };
        case 'webmcp': return { data: await cdpWebMcp(p) };
        case 'environment': { const e = await cdpEnvironment(p); return a.out ? { data: { fichier: save('l’environnement', JSON.stringify(e, null, 1)) } } : { data: e }; }
        case 'modules': return { data: await cdpModules(p) };
        case 'reconcile': {
          if (!a.dir) throw new InputError('Indiquez « dir » : le dossier des fichiers attendus.');
          const files = new Map<string, string>(), byName = new Map<string, string[]>(), root = c.session.path(a.dir);
          const walkDir = (d: string, n: number): void => { for (const e of readdirSync(d, { withFileTypes: true })) { if (files.size > 20_000) return; const q = join(d, e.name); if (e.isDirectory()) { if (n < 12 && e.name !== '.git') walkDir(q, n + 1); } else if (/\.(m?js|cjs|jsx|ts|tsx)$/i.test(e.name) && statSync(q).size < 32 << 20) { const h = createHash('sha256').update(readFileSync(q)).digest('hex'); if (!files.has(h)) files.set(h, q); byName.set(e.name, [...(byName.get(e.name) ?? []), q]); } } };
          walkDir(root, 0);
          const re = new RegExp(a.match, 'i'), l = (await cdpScripts(p)).filter((x) => !x.url.startsWith('(script') && re.test(x.url)), base = (u: string) => decodeURIComponent(u.split(/[?#]/)[0]).split('/').pop() ?? '';
          const rows = l.map((x) => { const f = files.get(x.hash), n = f ? [] : (byName.get(base(x.url)) ?? []); return { script: x.url.slice(-140), octets: x.size, etat: f ? 'identique' : n.length ? 'modifié' : 'absent du dossier', fichier: f ?? n[0] ?? '' }; }), seen = new Set(l.map((x) => x.hash));
          return { data: { scripts_charges: rows.length, identiques: rows.filter((r) => r.etat === 'identique').length, modifies: rows.filter((r) => r.etat === 'modifié').length, absents: rows.filter((r) => r.etat.startsWith('absent')).length, fichiers_jamais_charges: [...files].filter(([h]) => !seen.has(h)).length, liste: rows.sort((x, y) => x.etat.localeCompare(y.etat)) } };
        }
        case 'eval': { if (!a.expression) throw new InputError('Indiquez expression.'); c.session.need('exec', 'l’évaluation de code'); return { data: await cdpEval(p, a.expression) }; }
        default: {
          const l = await cdpSource(p, a.match);
          if (!a.out) return { text: l.map((s) => `// ${s.url} (${s.source.length} octets)\n${s.source}`).join('\n\n') || 'aucun script' };
          c.session.need('write', 'l’export des scripts');
          const d = c.session.path(a.out);
          mkdirSync(d, { recursive: true });
          return { data: l.map((s, i) => { const f = join(d, `${String(i).padStart(3, '0')}_${basename(s.url.split(/[?#]/)[0]).replace(/[^\w.-]/g, '_').slice(-60) || 'script.js'}`); writeFileSync(f, s.source); return { fichier: f, url: s.url, octets: s.source.length }; }) };
        }
      }
    },
  },
  {
    name: 'device', group: 'runtime', title: 'Appareil Android', perm: 'device', desc: 'Appareil Android par adb : liste, identité, propriétés, applications, composants, fichiers (lister, prendre, déposer), processus, services, fonctions, écran, fenêtre, interface, réglages, journal, rapport complet, capture, installer, désinstaller, lancer, arrêter, commande.',
    input: { action: t.oneOf(['list', 'client', 'info', 'props', 'packages', 'package', 'resolve', 'pull_apk', 'ls', 'pull', 'push', 'ps', 'features', 'services', 'display', 'window', 'ui', 'setting', 'logcat', 'bugreport', 'screenshot', 'install', 'uninstall', 'start', 'activity', 'stop', 'shell'], 'action', { def: 'list' }), serial: t.str('appareil'), name: t.str('paquet'), filter: t.str('filtre'), path: t.str('chemin sur l’appareil (ls, pull, push)'), file: t.str('fichier local (push, install)'), out: t.str('dossier (pull_apk) ou fichier à créer (pull, bugreport)'), component: t.str('activité « paquet/.Classe » (activity)'), intent: t.str('action d’intention (activity, resolve), ex. android.intent.action.VIEW'), data: t.str('adresse transmise (activity, resolve)'), space: t.oneOf(['system', 'secure', 'global'], 'espace de réglages (setting)', { def: 'global' }), key: t.str('réglage (setting) ; tous si absent'), command: t.str('commande (shell)'), lines: t.int('lignes du journal', { def: 300 }), reinstall: t.bool('remplacer si présent (install)', { def: false }), keep: t.bool('garder les données (uninstall)', { def: false }) },
    run: async (a, c) => {
      const o = { serial: a.serial ? q1(a.serial) : undefined }, sh = (...w: string[]) => adb(c, ['shell', ...w], o), pkg = () => { if (!a.name) throw new InputError('Indiquez name (nom du paquet).'); return q1(a.name); }, on = (p: string | undefined) => { if (!p) throw new InputError('Indiquez path (chemin sur l’appareil).'); if (/[\r\n'"`$;&|<>\\]/.test(p)) throw new InputError(`Chemin refusé : ${p}`); return p; }, quote = (p: string) => `'${p}'`;
      const newFile = (what: string): string => { if (!a.out) throw new InputError('Indiquez out.'); c.session.need('write', what); const f = c.session.path(a.out); if (existsSync(f)) throw new InputError(`« ${f} » existe déjà.`); return f; };
      const local = (): string => { if (!a.file) throw new InputError('Indiquez file (fichier local).'); const f = c.session.path(a.file); if (!existsSync(f)) throw new InputError(`Fichier introuvable : ${f}`); return f; };
      switch (a.action) {
        case 'list': return { data: (await adb(c, ['devices', '-l'])).split('\n').slice(1).map((l) => l.trim()).filter(Boolean).map((l) => { const [serie, etat, ...r] = l.split(/\s+/); return { serie, etat, details: r.join(' ') }; }) };
        case 'client': { const f = locate(ext('adb')); if (!f) throw new InputError(`adb est introuvable. Installation : ${installCommand(ext('adb'))?.join(' ') ?? ext('adb').url}`); return { data: { chemin: f, version: (await adb(c, ['version'])).trim().split('\n'), fonctions: (await adb(c, ['host-features']).catch(() => '')).trim().split(',').filter(Boolean) } }; }
        case 'info': { const p = Object.fromEntries([...(await sh('getprop')).matchAll(/\[(.+?)\]: \[(.*?)\]/g)].map((m) => [m[1], m[2]])), g = (k: string) => p[k] || undefined; return { data: { modele: `${g('ro.product.manufacturer') ?? ''} ${g('ro.product.model') ?? ''}`.trim(), appareil: g('ro.product.device'), android: g('ro.build.version.release'), api: g('ro.build.version.sdk'), correctif: g('ro.build.version.security_patch'), version: g('ro.build.display.id'), empreinte: g('ro.build.fingerprint'), processeurs: g('ro.product.cpu.abilist'), debogable: g('ro.debuggable') === '1', type: g('ro.build.type'), demarrage_verifie: g('ro.boot.verifiedbootstate'), chargeur: g('ro.boot.flash.locked') === '0' ? 'déverrouillé' : g('ro.boot.flash.locked') === '1' ? 'verrouillé' : undefined, chiffrement: g('ro.crypto.state'), noyau: (await sh('uname', '-a').catch(() => '')).trim(), selinux: (await sh('getenforce').catch(() => '')).trim(), langue: g('persist.sys.locale'), fuseau: g('persist.sys.timezone') } }; }
        case 'props': return { data: Object.fromEntries([...(await sh('getprop')).matchAll(/\[(.+?)\]: \[(.*?)\]/g)].filter((m) => !a.filter || m[1].includes(a.filter)).map((m) => [m[1], m[2]])) };
        case 'packages': return { data: (await sh('pm', 'list', 'packages', '-f', '-U')).split('\n').map((l) => l.trim().match(/^package:(.+)=([\w.]+)(?:\s+uid:(\d+))?/)).filter((m) => !!m && (!a.filter || m[2].includes(a.filter))).map((m) => ({ paquet: m![2], apk: m![1], uid: m![3] ?? '' })) };
        case 'package': {
          const tx = await sh('dumpsys', 'package', pkg()), one = (re: RegExp) => tx.match(re)?.[1], perms = [...new Set([...tx.matchAll(/^\s+([\w.]+\.permission\.[\w.]+)(?:: granted=(true|false))?/gm)].map((m) => `${m[1]}${m[2] === 'true' ? ' (accordée)' : m[2] === 'false' ? ' (refusée)' : ''}`))];
          return { data: { paquet: a.name, version: one(/versionName=(\S+)/), code: one(/versionCode=(\d+)/), api_min: one(/minSdk=(\d+)/), api_cible: one(/targetSdk=(\d+)/), uid: one(/userId=(\d+)/) ?? one(/appId=(\d+)/), chemin: one(/codePath=(\S+)/), bibliotheques: one(/legacyNativeLibraryDir=(\S+)/), abi: one(/primaryCpuAbi=(\S+)/), installe: one(/firstInstallTime=([^\n]+)/), mis_a_jour: one(/lastUpdateTime=([^\n]+)/), installateur: one(/installerPackageName=(\S+)/), drapeaux: one(/\bflags=\[ ?([^\]]*)\]/), signature: one(/signatures=\[([^\]]*)\]/) ?? one(/signatures:\[([^\]]*)\]/), permissions: perms.slice(0, 120) } };
        }
        case 'resolve': { const w = [...(a.intent ? ['-a', q1(a.intent)] : []), ...(a.data ? ['-d', quote(on(a.data))] : [])], act = await sh('cmd', 'package', 'query-activities', '--brief', ...w, ...(a.name ? ['-p', pkg()] : [])).catch(() => ''), svc = await sh('cmd', 'package', 'query-services', '--brief', ...w, ...(a.name ? ['-p', pkg()] : [])).catch(() => ''), pick = (s: string) => s.split('\n').map((l) => l.trim()).filter((l) => /^[\w.]+\/[\w.$]+$/.test(l)); return { data: { activites: pick(act), services: pick(svc) } }; }
        case 'pull_apk': {
          if (!a.out) throw new InputError('Indiquez out.');
          const n = pkg();
          c.session.need('write', 'la récupération de l’APK');
          const d = c.session.path(a.out);
          mkdirSync(d, { recursive: true });
          const paths = (await sh('pm', 'path', n)).split('\n').map((l) => l.trim().replace(/^package:/, '')).filter(Boolean), out: string[] = [];
          if (!paths.length) throw new InputError(`Paquet introuvable : ${n}`);
          for (const p of paths) { const f = join(d, `${n}_${basename(p)}`); await adb(c, ['pull', p, f], { ...o, timeoutMs: 600_000 }); out.push(f); }
          return { data: out, next: ['open', 'android'] };
        }
        case 'ls': return { data: (await sh('ls', '-la', quote(on(a.path ?? '/sdcard')))).split('\n').map((l) => l.trim().match(/^([bcdlps-][rwxstST-]{9})\S*\s+(?:\d+\s+)?(\S+)\s+(\S+)\s+(?:(\d+)(?:,\s*\d+)?\s+)?(\d{4}-\d\d-\d\d \d\d:\d\d)\s+(.+)$/)).filter((m) => !!m).map((m) => ({ droits: m![1], proprietaire: `${m![2]}:${m![3]}`, taille: m![4] ? Number(m![4]) : '', date: m![5], nom: m![6] })) };
        case 'pull': { const f = newFile('la copie depuis l’appareil'), r = await adb(c, ['pull', on(a.path), f], { ...o, timeoutMs: 600_000 }); return { data: { fichier: f, octets: existsSync(f) && statSync(f).isFile() ? statSync(f).size : undefined, sortie: r.trim().split('\n').pop() }, next: ['open'] }; }
        case 'push': { c.session.need('exec', 'le dépôt d’un fichier sur l’appareil'); return { text: (await adb(c, ['push', local(), on(a.path)], { ...o, timeoutMs: 600_000 })).trim() }; }
        case 'ps': return { data: (await sh('ps', '-A', '-o', 'USER,PID,PPID,RSS,NAME').catch(() => sh('ps'))).split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((w) => w.length >= 5 && (!a.filter || w.join(' ').includes(a.filter))).map((w) => ({ utilisateur: w[0], pid: Number(w[1]), parent: Number(w[2]), memoire_ko: Number(w[3]), nom: w.slice(4).join(' ') })) };
        case 'features': return { data: (await sh('pm', 'list', 'features')).split('\n').map((l) => l.trim().replace(/^feature:/, '')).filter((l) => l && (!a.filter || l.includes(a.filter))) };
        case 'services': return { data: [...(await sh('service', 'list')).matchAll(/^\d+\s+([^:]+): \[(.*?)\]/gm)].filter((m) => !a.filter || m[0].includes(a.filter)).map((m) => ({ service: m[1], interface: m[2] })) };
        case 'display': { const d = await sh('dumpsys', 'display'); return { data: { taille: (await sh('wm', 'size')).trim().split('\n'), densite: (await sh('wm', 'density')).trim().split('\n'), ecrans: [...new Set([...d.matchAll(/DisplayDeviceInfo\{"([^"]*)"[^}]*?(\d+ x \d+)/g)].map((m) => `${m[1]} ${m[2]}`))], rotation: d.match(/mCurrentOrientation=(\d)/)?.[1], frequence: d.match(/fps=([\d.]+)/)?.[1] } }; }
        case 'window': { const d = await sh('dumpsys', 'window'), act = await sh('dumpsys', 'activity', 'activities').catch(() => ''); return { data: { fenetre_active: d.match(/mCurrentFocus=Window\{\S+ \S+ ([^}]+)\}/)?.[1], application: d.match(/mFocusedApp=.*?([\w.]+\/[\w.$]+)/)?.[1], ecran_allume: /mAwake=true|screenState=SCREEN_STATE_ON/.test(d) || undefined, verrouille: /mDreamingLockscreen=true|isKeyguardShowing=true/.test(d), activites: [...new Set([...act.matchAll(/ActivityRecord\{\S+ \S+ ([\w.]+\/[\w.$]+)/g)].map((m) => m[1]))].slice(0, 40), fenetres: [...new Set([...d.matchAll(/Window #\d+ Window\{\S+ \S+ ([^}]+)\}/g)].map((m) => m[1]))].slice(0, 60) } }; }
        case 'ui': {
          const xml = await adb(c, ['exec-out', 'uiautomator', 'dump', '/dev/tty'], { ...o, timeoutMs: 60_000 }), root = xml.match(/<hierarchy[\s\S]*<\/hierarchy>/)?.[0];
          if (!root) throw new InputError(xml.trim().slice(0, 200) || 'Interface illisible.');
          const L: string[] = [], at = (s: string, k: string) => s.match(new RegExp(`\\b${k}="([^"]*)"`))?.[1] ?? '';
          let d = 0;
          for (const m of root.matchAll(/<(\/?)node\b([^>]*?)(\/?)>/g)) { if (m[1]) { d--; continue; } const s = m[2], tx = at(s, 'text') || at(s, 'content-desc'); if (L.length < 1500) L.push(`${'  '.repeat(d)}${at(s, 'class').split('.').pop()}${at(s, 'resource-id') ? ` #${at(s, 'resource-id').split('/').pop()}` : ''}${tx ? ` « ${tx.slice(0, 80)} »` : ''}${at(s, 'clickable') === 'true' ? ' [cliquable]' : ''} ${at(s, 'bounds')}`); if (!m[3]) d++; }
          return { text: L.join('\n') };
        }
        case 'setting': return a.key ? { data: { espace: a.space, reglage: a.key, valeur: (await sh('settings', 'get', a.space, q1(a.key))).trim() } } : { data: Object.fromEntries((await sh('settings', 'list', a.space)).split('\n').map((l) => l.trim().split('=')).filter((w) => w.length > 1 && (!a.filter || w[0].includes(a.filter))).map((w) => [w[0], w.slice(1).join('=').slice(0, 200)])) };
        case 'logcat': return { text: await adb(c, ['logcat', '-d', '-t', String(a.lines), ...(a.filter ? ['-s', q1(a.filter)] : [])], { ...o, max: 8 << 20 }) };
        case 'bugreport': { const f = newFile('le rapport'); await adb(c, ['bugreport', f], { ...o, timeoutMs: 900_000 }); const real = existsSync(f) ? f : existsSync(`${f}.zip`) ? `${f}.zip` : null; if (!real) throw new InputError('Le rapport n’a pas été produit.'); return { data: { fichier: real, octets: statSync(real).size }, next: ['open', 'unpack'] }; }
        case 'screenshot': {
          const f = locate(ext('adb'));
          if (!f) throw new InputError('adb est introuvable.');
          const b = await new Promise<Buffer>((res, rej) => { const p = spawn(f, [...(o.serial ? ['-s', o.serial] : []), 'exec-out', 'screencap', '-p'], { windowsHide: true }), l: Buffer[] = [], k = setTimeout(() => { p.kill('SIGKILL'); rej(new InputError('Capture : délai dépassé.')); }, 30_000); p.stdout.on('data', (d) => l.push(d)); p.on('error', rej); p.on('close', () => { clearTimeout(k); res(Buffer.concat(l)); }); });
          if (b.subarray(1, 4).toString() !== 'PNG') throw new InputError('Capture impossible.');
          return { text: `capture ${b.length} octets`, image: { mime: 'image/png', data: b.toString('base64') } };
        }
        case 'install': { c.session.need('exec', 'l’installation d’une application'); return { text: (await adb(c, ['install', ...(a.reinstall ? ['-r'] : []), local()], { ...o, timeoutMs: 600_000 })).trim() }; }
        case 'uninstall': { c.session.need('exec', 'la désinstallation d’une application'); return { text: (await adb(c, ['uninstall', ...(a.keep ? ['-k'] : []), pkg()], { ...o, timeoutMs: 120_000 })).trim() }; }
        case 'start': { c.session.need('exec', 'le lancement d’une application'); return { text: (await sh('monkey', '-p', pkg(), '-c', 'android.intent.category.LAUNCHER', '1')).trim().split('\n').slice(-3).join('\n') }; }
        case 'activity': { c.session.need('exec', 'le lancement d’une activité'); if (!a.component && !a.intent) throw new InputError('Indiquez component ou intent.'); if (a.component && !/^[\w.]+\/[\w.$]+$/.test(a.component)) throw new InputError(`Composant refusé : ${a.component}`); return { text: (await sh('am', 'start', '-W', ...(a.component ? ['-n', quote(a.component)] : []), ...(a.intent ? ['-a', q1(a.intent)] : []), ...(a.data ? ['-d', quote(on(a.data))] : []))).trim() }; }
        case 'stop': { c.session.need('exec', 'l’arrêt d’une application'); await sh('am', 'force-stop', pkg()); return { data: { arretee: a.name } }; }
        default: { if (!a.command) throw new InputError('Indiquez command.'); c.session.need('exec', 'une commande sur l’appareil'); return { text: await adb(c, ['shell', a.command], { ...o, timeoutMs: 120_000 }) }; }
      }
    },
  },
  {
    name: 'process', group: 'runtime', title: 'Processus', desc: 'Processus locaux : liste, modules chargés ; windows, ui et ui_action observent ou actionnent l’interface d’un programme Windows (UI Automation) ; run lance un programme et relève sortie, code et durée, capture enregistre ce relevé, compare en confronte deux.',
    input: { action: t.oneOf(['list', 'modules', 'run', 'capture', 'compare', 'windows', 'ui', 'ui_action'], 'action', { def: 'list' }), filter: t.str('nom (list, ui : regex)'), pid: t.int('processus (modules, ui)'), title: t.str('titre de fenêtre (ui)'), id: t.str('AutomationId (ui_action)'), name: t.str('nom de l’élément (ui_action)'), value: t.str('valeur à saisir (ui_action) ; sinon l’élément est actionné'), wait: t.int('millisecondes : observer les changements (ui) ou attendre l’effet (ui_action)', { min: 0, max: 60_000 }), target: TARGET, args: t.strs('arguments (run, capture)'), input: t.str('texte envoyé sur l’entrée standard (run, capture)'), cwd: t.str('dossier de travail (run, capture)'), timeout: t.int('secondes (run, capture)', { def: 60 }), out: t.str('fichier JSON à créer (capture)'), other: t.str('second relevé (compare) ; le premier est « out »') },
    run: async (a, c) => {
      const win = process.platform === 'win32';
      if (a.action === 'windows') return { data: (await winUi({ mode: 'windows', pid: a.pid, title: a.title }, c.signal)).map((w: any) => ({ titre: w.name, pid: w.pid, classe: w.cls, cadre: w.box })) };
      if (a.action === 'ui') {
        if (!a.pid && !a.title) throw new InputError('Indiquez pid ou title.');
        const r = await winUi({ mode: 'tree', pid: a.pid, title: a.title, wait: a.wait ?? 0 }, c.signal), re = a.filter ? new RegExp(a.filter, 'i') : null;
        if (r.before) return { data: { elements: r.after.length, ...uiDiff(r.before, r.after) } };
        return { text: r.after.map(uiLine).filter((l: string) => !re || re.test(l)).join('\n'), limits: r.after.length >= 2000 ? ['2000 éléments au plus'] : [] };
      }
      if (a.action === 'ui_action') {
        if (!a.pid && !a.title) throw new InputError('Indiquez pid ou title.');
        if (!a.id && !a.name) throw new InputError('Indiquez id ou name.');
        c.session.need('exec', 'une action sur l’interface d’un programme');
        const r = await winUi({ mode: 'act', pid: a.pid, title: a.title, id: a.id, name: a.name, value: a.value, wait: a.wait ?? 600 }, c.signal);
        return { data: { action: `${a.id ? '#' + a.id : a.name}${a.value !== undefined ? ' = ' + a.value : ''}`, ...uiDiff(r.before ?? [], r.after) } };
      }
      if (a.action === 'compare') {
        if (!a.out || !a.other) throw new InputError('Indiquez out (premier relevé) et other (second).');
        const rd = (p: string) => { try { return JSON.parse(readFileSync(c.session.path(p), 'utf8')); } catch (e: any) { throw new InputError(`Relevé illisible : ${e.message}`); } }, A = rd(a.out), B = rd(a.other), lines = (x: string, y: string) => { const X = new Set(x.split(/\r?\n/)), Y = new Set(y.split(/\r?\n/)); return { ajoutees: [...Y].filter((l) => !X.has(l)).slice(0, 200), disparues: [...X].filter((l) => !Y.has(l)).slice(0, 200) }; }, files = (x: any) => new Map<string, string>((x.fichiers ?? []).map((f: any) => [f.chemin, f.sha256])), FA = files(A), FB = files(B);
        return { data: { code: A.code === B.code ? A.code : `${A.code} → ${B.code}`, duree_ms: `${A.duree_ms} → ${B.duree_ms}`, sortie: lines(A.sortie, B.sortie), erreurs: lines(A.erreurs, B.erreurs), fichiers: { ajoutes: [...FB.keys()].filter((k) => !FA.has(k)), disparus: [...FA.keys()].filter((k) => !FB.has(k)), modifies: [...FB].filter(([k, h]) => FA.has(k) && FA.get(k) !== h).map(([k]) => k) } } };
      }
      if (a.action === 'capture') {
        c.session.need('exec', 'le lancement d’un programme');
        if (!a.out) throw new InputError('Indiquez out (fichier JSON à créer).');
        c.session.need('write', 'le relevé');
        const dst = c.session.path(a.out);
        if (existsSync(dst)) throw new InputError(`« ${dst} » existe déjà.`);
        const f = realPath(c), cwd = a.cwd ? c.session.path(a.cwd) : undefined, snap = (): Map<string, string> => { const m = new Map<string, string>(); if (!cwd) return m; const w = (d: string, n: number): void => { for (const e of readdirSync(d, { withFileTypes: true })) { if (m.size > 5000) return; const q = join(d, e.name); if (e.isDirectory()) { if (n < 8) w(q, n + 1); } else if (e.isFile() && statSync(q).size < 64 << 20) m.set(q, createHash('sha256').update(readFileSync(q)).digest('hex')); } }; w(cwd, 0); return m; };
        const before = snap(), r = await run(f, a.args ?? [], { signal: c.signal, timeoutMs: a.timeout * 1000, cwd, input: a.input }), after = snap(), changed = [...after].filter(([k, h]) => before.get(k) !== h);
        const rec = { programme: f, sha256: c.target().sha256, arguments: a.args ?? [], date: new Date().toISOString(), code: r.code, duree_ms: Math.round(r.ms), delai_depasse: r.timedOut, sortie: r.out, erreurs: r.err, fichiers: changed.map(([k, h]) => ({ chemin: k.slice((cwd ?? '').length + 1), sha256: h, nouveau: !before.has(k) })), supprimes: [...before.keys()].filter((k) => !after.has(k)).map((k) => k.slice((cwd ?? '').length + 1)) };
        writeNew(dst, JSON.stringify(rec, null, 1));
        return { data: { releve: dst, code: rec.code, duree_ms: rec.duree_ms, sortie: r.out.slice(0, 2000), fichiers: rec.fichiers.length, supprimes: rec.supprimes.length }, next: ['process action=compare out=… other=…'] };
      }
      if (a.action === 'run') { c.session.need('exec', 'le lancement d’un programme'); const f = realPath(c); const r = await run(f, a.args ?? [], { signal: c.signal, timeoutMs: a.timeout * 1000, cwd: a.cwd ? c.session.path(a.cwd) : undefined, input: a.input }); return { data: { programme: f, arguments: a.args ?? [], code: r.code, duree_ms: Math.round(r.ms), delai_depasse: r.timedOut, sortie: r.out, erreurs: r.err } }; }
      if (a.action === 'modules') {
        if (!a.pid) throw new InputError('Indiquez pid.');
        if (win) { const r = await run('tasklist', ['/m', '/fi', `PID eq ${a.pid}`, '/fo', 'csv', '/nh'], { signal: c.signal }); const m = r.out.match(/"([^"]*)","(\d+)","([^"]*)"/); if (!m) throw new InputError('Processus introuvable ou accès refusé.'); return { data: { processus: m[1], pid: Number(m[2]), modules: m[3].split(',').map((s) => s.trim()) } }; }
        const maps = readFileSync(`/proc/${a.pid}/maps`, 'utf8');
        return { data: [...new Set([...maps.matchAll(/\s(\/\S+)$/gm)].map((m) => m[1]))] };
      }
      const f = a.filter?.toLowerCase();
      if (win) { const r = await run('tasklist', ['/fo', 'csv', '/nh'], { signal: c.signal }); return { data: [...r.out.matchAll(/^"([^"]*)","(\d+)","([^"]*)","(\d+)","([^"]*)"/gm)].filter((m) => !f || m[1].toLowerCase().includes(f)).map((m) => ({ nom: m[1], pid: Number(m[2]), memoire: m[5].replace(/[^\dKMko]/g, ' ').trim() })) }; }
      const r = await run('ps', ['-eo', 'pid,comm,args'], { signal: c.signal });
      return { data: r.out.split('\n').slice(1).map((l) => l.trim().match(/^(\d+)\s+(\S+)\s+(.*)$/)).filter((m) => !!m && (!f || m[0].toLowerCase().includes(f))).map((m) => ({ pid: Number(m![1]), nom: m![2], commande: m![3].slice(0, 160) })) };
    },
  },
];
