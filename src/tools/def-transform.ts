// Transformations de données (décodage, déchiffrement, décompression en chaîne) et indicateurs de compromission.
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, statSync } from 'node:fs';
import { gunzipSync, inflateRawSync, inflateSync } from 'node:zlib';
import { basename, join, relative } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET, identity } from './def-session.ts';
import { parseOps, runOps, OPS, ALIASES, TransformError, printable, detectLayer } from '../native/transforms.ts';
import { extractIocs, defang, toCsv, toStix, toMisp, toSuricata, type Ioc, type Source } from '../native/iocs.ts';
import { scanStrings } from '../native/strings.ts';
import { xorSearch, stackStrings } from '../native/hidden.ts';
import { identify } from '../formats/identify.ts';
import { entropy, hexdump, human, parseNum } from '../util/bin.ts';
import { deobfuscate, type Lang } from '../native/deobf.ts';
import { Ole } from '../formats/docs.ts';
import { openArchive } from '../archive/archive.ts';
import { writeNew } from '../util/write.ts';
import { walkDir, walkLimits } from '../util/files.ts';

/** Texte d'un script : UTF-16 (avec ou sans BOM), UTF-8, sinon latin1. */
function scriptText(b: Buffer): string {
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) return b.subarray(2).toString('utf16le');
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) return Buffer.from(b.subarray(2)).swap16().toString('utf16le');
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return b.subarray(3).toString('utf8');
  if (b.length >= 4 && b[1] === 0 && b[3] === 0 && b[0] !== 0) return b.toString('utf16le');
  const u = b.toString('utf8');
  return u.includes('�') ? b.toString('latin1') : u;
}
/** Macros VBA d'un document Office (OLE2 ou OOXML), ou null. */
function macros(x: Target): string | null {
  const list: Ole[] = [];
  try {
    if (x.data[0] === 0x50 && x.data[1] === 0x4b) { const ar = openArchive(x.data, 'zip', x.name); for (const e of ar?.entries ?? []) if (/vbaProject\.bin$/i.test(e.path)) list.push(new Ole(e.read())); }
    else if (x.data.length > 8 && x.data.readUInt32BE(0) === 0xd0cf11e0) list.push(new Ole(x.data));
  } catch { return null; }
  const mac = list.flatMap((o) => { try { return o.vba(); } catch { return []; } });
  return mac.length ? mac.map((m) => `' ===== module ${m.module}\n${m.code}`).join('\n\n') : null;
}

const MAX_IN = 512 << 20;
/** Données à transformer ; `cut` : octets laissés de côté au-delà de 512 Mio (signalés dans le résultat). */
function source(a: any, c: Ctx): { buf: Buffer; from: string; x?: Target; cut?: number } {
  if (a.data !== undefined && a.data !== null) return { buf: Buffer.from(String(a.data), 'utf8'), from: 'texte fourni' };
  const x = c.target();
  const at = a.at === undefined ? '' : String(a.at).trim();
  const fileRange = (o: number) => {
    if (!(o >= 0 && o <= x.data.length)) throw new InputError(`Décalage hors du fichier : 0x${o.toString(16)} (taille 0x${x.data.length.toString(16)}).`);
    const want = Math.min(a.size ?? x.data.length - o, x.data.length - o), n = Math.min(want, MAX_IN);
    return { buf: x.data.subarray(o, o + n), from: `${x.name} @ fichier 0x${o.toString(16)}`, x, cut: want - n };
  };
  if (!at) return fileRange(0);
  if (/^file:/i.test(at) || !x.isNative) { let o: number; try { o = parseNum(at.replace(/^file:/i, '')); } catch { throw new InputError(`Décalage illisible : ${at}`); } return fileRange(o); }
  const p = x.program, ad = x.addr(at), seg = p.seg(ad);
  if (!seg) throw new InputError(`Adresse hors de l’image : ${at}`);
  const want = a.size ?? seg.end - ad, n = Math.min(want, MAX_IN), r = p.read(ad, n);
  if (!r) throw new InputError(`Lecture impossible à ${p.fmt(ad)}.`);
  return { buf: Buffer.from(r), from: `${x.name} @ ${p.fmt(ad)}`, x, cut: want - n };
}
function view(b: Buffer, as: string, limit: number): any {
  const part = b.subarray(0, limit), more = b.length > limit ? `\n… (${b.length - limit} octets de plus ; limit=… pour en voir davantage)` : '';
  let mode = as;
  if (mode === 'auto') { const s = b.subarray(0, 65536); mode = s.length && printable(s) > 0.92 && !s.toString('utf8').includes('�') ? 'text' : 'hex'; }
  if (mode === 'text') return part.toString('utf8') + more;
  if (mode === 'base64') return part.toString('base64') + more;
  if (mode === 'strings') { const l = scanStrings(b, { min: 4, utf16: true, max: 500 }); return l.length ? l.map((s) => ({ decalage: '0x' + s.off.toString(16), codage: s.enc, texte: s.text.slice(0, 200) })) : 'aucune chaîne'; }
  return hexdump(part) + more;
}

/** Textes où chercher : chaînes (tout codage) ; avec `hidden`, chaînes masquées par XOR, construites sur la pile, codées en Base64. */
const WIN = 4096, STEP = 3840;
/** Découpe un long texte en fenêtres qui se chevauchent : rien n'est perdu, rien n'est compté deux fois. */
function* windows(text: string, base: number, fmt: (n: number) => string, scale: number, where: string, revealed = false): Generator<Source> {
  const r = revealed ? { revealed: true } : {};
  if (text.length <= WIN) { yield { text, where, base, fmt, scale, ...r }; return; }
  for (let k = 0; k < text.length; k += STEP) {
    const last = k + WIN >= text.length;
    yield { text: text.slice(k, k + WIN), where, base: base + Math.round(k * scale), fmt, scale, ...(last ? {} : { until: STEP }), ...r };
    if (last) break;
  }
}
const SCALE: Record<string, number> = { utf16le: 2, utf16be: 2, utf32le: 4, utf32be: 4 };
const CHUNK = 64 << 20, OVERLAP = 64 << 10;
/** Chaînes d'un fichier de toute taille, lu par blocs de 64 Mio qui se chevauchent (une chaîne à cheval n'est pas perdue). */
/** Chaînes d'un fichier lu par morceaux ; un fichier illisible, ou dont la lecture s'arrête, est signalé par `fail`. */
function* fileStrings(path: string, rel: string, fail: (why: string) => void): Generator<Source> {
  let fd: number;
  try { fd = openSync(path, 'r'); } catch (e: any) { fail(`${rel} (${e.code ?? 'illisible'})`); return; }
  try {
    const size = fstatSync(fd).size, buf = Buffer.allocUnsafe(Math.min(size, CHUNK + OVERLAP)), fmt = (n: number) => `${rel}:0x${n.toString(16)}`;
    for (let off = 0; off < size; off += CHUNK) {
      let n: number;
      try { n = readSync(fd, buf, 0, Math.min(CHUNK + OVERLAP, size - off), off); } catch (e: any) { fail(`${rel} (lecture arrêtée à 0x${off.toString(16)} : ${e.code ?? 'erreur'})`); return; }
      const last = off + CHUNK >= size;
      for (const s of scanStrings(buf.subarray(0, n), { min: 6, utf16: true, max: 10_000_000 })) { if (!last && s.off >= CHUNK) continue; yield* windows(s.text, off + s.off, fmt, SCALE[s.enc] ?? 1, fmt(off + s.off)); }
    }
  } finally { closeSync(fd); }
}
const SCRIPTS = /^(?:powershell|batch|vbs|vbe|js|jse|hta|wsf|shell|python|text)$/;
/** Texte lisible caché dans un bloc Base64 : UTF-8, UTF-16 (PowerShell -EncodedCommand) ou flux compressé. */
function base64Text(s: string): { text: string; how: string } | null {
  const d = Buffer.from(s, 'base64');
  if (d.length < 8) return null;
  if (printable(d) > 0.9) return { text: d.toString('utf8'), how: 'Base64' };
  if (d.length % 2 === 0) { let z = 0; for (let i = 1; i < d.length; i += 2) if (!d[i]) z++; if (z > d.length * 0.4) { const t = d.toString('utf16le'); if (printable(Buffer.from(t, 'latin1')) > 0.9) return { text: t, how: 'Base64 UTF-16' }; } }
  for (const [f, how] of [[inflateRawSync, 'Base64 + Deflate'], [gunzipSync, 'Base64 + gzip'], [inflateSync, 'Base64 + zlib']] as const) { try { const u = f(d); if (u.length && printable(u) > 0.9) return { text: u.toString('utf8'), how }; } catch { /* autre codage */ } }
  return null;
}
/** Textes où chercher : chaînes (tout codage) ; avec `hidden`, chaînes masquées par XOR, construites sur la pile, codées en
 * Base64 (UTF-8, UTF-16, compressées), et, pour un script, le script désobscurci avec chacune de ses couches. */
function* sources(x: Target, hidden: boolean, notes: string[]): Generator<Source> {
  const native = x.isNative;
  const list = native ? x.strings.list : scanStrings(x.data, { min: 6, utf16: true, utf32: true, max: 10_000_000 });
  if (list.length >= 10_000_000) notes.push('10 millions de chaînes lues au plus : la fin du fichier n’a pas été parcourue');
  const fmt = native ? (n: number) => x.program.fmt(n) : (n: number) => '0x' + n.toString(16);
  for (const s of list) {
    const base = native ? s.addr : s.off;
    yield* windows(s.text, base, fmt, SCALE[s.enc] ?? 1, fmt(base));
    if (!hidden) continue;
    // Blocs Base64 (y compris au milieu d'une ligne de script)
    for (const m of s.text.matchAll(/[A-Za-z0-9+/]{16,}={0,2}/g)) {
      if (m[0].length % 4) continue;
      const t = base64Text(m[0]);
      if (t) { const w = `${fmt(base)} (${t.how})`; yield* windows(t.text, base, () => w, 0, w); }
    }
  }
  if (hidden && !native && (SCRIPTS.test(x.ident.type) || /\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|wsf)$/i.test(x.name))) {
    try {
      const r = deobfuscate(scriptText(x.data.subarray(0, 8 << 20)));
      // Mêmes octets relus : une valeur déjà vue n'est pas recomptée (revealed), seules les valeurs révélées s'ajoutent
      yield* windows(r.text, 0, () => 'script désobscurci', 0, 'script désobscurci', true);
      for (const [i, q] of r.layers.entries()) { const w = `couche ${i + 1} (${q.kind})`; yield* windows(q.text, 0, () => w, 0, w, true); }
    } catch { /* script illisible : les chaînes suffisent */ }
  }
  if (!hidden) return;
  const xs = xorSearch(x.data, { min: 6, max: 20000 });
  if (xs.length >= 20000) notes.push('20 000 textes masqués par XOR examinés au plus (xor_search pour le détail)');
  for (const h of xs) { const w = `0x${h.off.toString(16)} (${h.method} 0x${h.key.toString(16).padStart(2, '0')})`; yield* windows(h.text, h.off, () => w, 0, w); }
  if (native) {
    try {
      const p = x.program;
      if ((p.arch.cpu === 'x86' || p.arch.cpu === 'x64') && x.data.length < 64 << 20) for (const f of x.analysis.list) { if (f.isImport) continue; for (const s of stackStrings(p, f, 6)) yield { text: s.text, where: `${p.fmt(s.at)} (pile)` }; }
    } catch { /* analyse impossible : on garde le reste */ }
  }
}
const TYPES = ['url', 'domaine', 'ipv4', 'ipv6', 'courriel', 'registre', 'chemin', 'objet_nomme', 'tube_nomme', 'user_agent', 'bitcoin', 'ethereum', 'monero', 'empreinte', 'cve'];

export const transformTools: Tool[] = [
  {
    name: 'transform', group: 'data', title: 'Transformer des données', core: true,
    desc: 'Décode, déchiffre et décompresse en chaîne, à la manière de CyberChef : Base64 (alphabet libre), Base32, Base58, Ascii85, hexadécimal, URL, échappements, codes de caractères, XOR, ROT, RC4, AES (ECB, CBC, CTR, CFB, OFB, GCM), DES, 3DES, ChaCha20, Salsa20, TEA, XTEA, empreintes, zlib, gzip, LZMA, XZ, bzip2, LZ4, Zstandard, Brotli, Snappy, LZNT1, Xpress, LZO, LZFSE, LZVN, LZW. « auto » retire seul les couches reconnues. Sur un texte (data=), la cible ou une plage (at=, size=) ; open=true analyse le résultat comme une nouvelle cible.',
    input: { target: TARGET, ops: t.req('opérations séparées par « | », ex. « base64 | xor 0x5a | zlib » ; « auto » devine les couches ; « list » donne la liste'), data: t.str('texte à transformer (au lieu de la cible)'), at: t.str('début dans la cible : adresse, nom ou file:0x… (défaut : début du fichier)'), size: t.int('octets à lire (défaut : jusqu’à la fin du segment ou du fichier ; 512 Mio au plus, le reste est signalé)', { min: 1 }), as: t.oneOf(['auto', 'text', 'hex', 'base64', 'strings'] as const, 'affichage du résultat', { def: 'auto' }), limit: t.int('octets affichés', { def: 4096, min: 16, max: 1 << 20 }), out: t.str('fichier où écrire le résultat'), open: t.bool('ouvrir le résultat comme une nouvelle cible', { def: false }) },
    run: (a, c) => {
      if (/^\s*(?:list|liste|help|aide)\s*$/i.test(a.ops)) {
        const al = new Map<string, string[]>();
        for (const [k, v] of Object.entries(ALIASES)) al.set(v, [...(al.get(v) ?? []), k]);
        return { data: [{ operation: 'auto', role: 'reconnaît et retire les couches successives (Base64, hexadécimal, URL, UTF-16, gzip, zlib, XZ, LZMA, bzip2, LZ4, Zstandard, LZFSE)', alias: '' }, ...Object.entries(OPS).map(([k, v]) => ({ operation: k, role: v.desc, alias: (al.get(k) ?? []).join(', ') }))], noEvidence: true };
      }
      const src = source(a, c);
      let res;
      try { res = runOps(src.buf, parseOps(a.ops)); } catch (e: any) { if (e instanceof TransformError) throw new InputError(`Transformation impossible : ${e.message}.`); throw e; }
      const out = res.out, id = identify(out), known = !['data', 'text', 'unknown'].includes(id.type);
      const data: any = { source: `${src.from} (${src.buf.length} octets)`, etapes: res.steps.length ? res.steps : 'aucune (opérations sans effet)', resultat: `${out.length} octets (${human(out.length)}), entropie ${entropy(out.subarray(0, 1 << 20)).toFixed(2)}`, type: `${id.type} — ${id.desc}` };
      const layer = detectLayer(out);
      if (layer) data.couche_restante = `${layer} reconnu : ajoutez « | ${layer} » ou « | auto »`;
      if (a.out) {
        const o = c.session.path(a.out);
        if (existsSync(o)) throw new InputError(`« ${o} » existe déjà : choisissez un autre nom.`);
        c.session.need('write', 'l’écriture du résultat');
        writeNew(o, out);
        data.fichier = o;
      }
      if (a.open) {
        if (!out.length) throw new InputError('Résultat vide : rien à ouvrir.');
        const n = c.session.add(`${src.x?.path ?? 'donnees'}!transform-${Date.now().toString(36)}`, Buffer.from(out), {}, true);
        data.nouvelle_cible = identity(n);
        return { data, limits: src.cut ? [`entrée limitée à 512 Mio : ${src.cut} octets suivants non traités`] : [], next: ['inspect', 'strings', 'triage'] };
      }
      data.contenu = view(out, a.as, a.limit);
      return { data, limits: src.cut ? [`entrée limitée à 512 Mio : ${src.cut} octets suivants non traités (at= et size= pour la suite)`] : [], next: known ? ['transform open=true (analyser le résultat)', 'transform out=… (l’écrire)'] : layer ? [`transform ops=« … | ${layer} »`] : [] };
    },
  },
  {
    name: 'deobfuscate', group: 'triage', title: 'Désobscurcir un script',
    desc: 'Désobscurcit sans rien exécuter un script PowerShell, VBScript/VBA (macros d’un document Office comprises), batch ou JavaScript simple : concaténations, [char], -f, -join, -replace, inversions, Base64, flux compressés, -EncodedCommand, constantes propagées, $env:ComSpec[4,15,25], Chr(), StrReverse(), carets et %VAR:~n,m%. Les charges décodées deviennent des couches, désobscurcies à leur tour ; comportements et indicateurs relevés.',
    input: { target: TARGET, data: t.str('script à désobscurcir (au lieu de la cible)'), lang: t.oneOf(['auto', 'powershell', 'vbscript', 'batch', 'javascript'] as const, 'langage', { def: 'auto' }), layer: t.int('couche à afficher en entier (0 = le script)', { min: 0, max: 100 }), limit: t.int('caractères affichés par couche', { def: 8000, min: 200, max: 4 << 20 }), out: t.str('fichier où écrire le résultat (script et couches)') },
    run: (a, c) => {
      let src: string, name: string, hint = '', cutNote = '';
      if (a.data !== undefined && a.data !== null) { src = String(a.data); name = 'texte fourni'; }
      else {
        const x = c.target();
        name = x.name; hint = `${x.ident.type} ${x.name}`;
        const vba = /^(?:ole|doc|xls|ppt|docx|xlsx|pptx|docm|xlsm|pptm)$/.test(x.ident.type) || /\.(?:doc|xls|ppt)[mx]?$/i.test(x.name) ? macros(x) : null;
        if (vba) { src = vba; hint = 'vba'; }
        else if (x.ident.category === 'document' && /^(?:ole|doc|xls|ppt)/.test(x.ident.type)) throw new InputError('Document Office sans macro VBA.');
        else { src = scriptText(x.data.subarray(0, 32 << 20)); if (x.data.length > 32 << 20) cutNote = `fichier de plus de 32 Mio : seuls les 32 premiers Mio sont lus`; }
      }
      if (!src.trim()) throw new InputError('Script vide.');
      const lang = (a.lang === 'auto' ? undefined : a.lang) as Lang | undefined;
      const r = deobfuscate(src, lang ?? (hint ? (/vba|vbs|vbe|hta|wsf/i.test(hint) ? 'vbscript' : /powershell|ps1/i.test(hint) ? 'powershell' : /batch|\.bat|\.cmd/i.test(hint) ? 'batch' : /\.jse?\b|javascript/i.test(hint) ? 'javascript' : undefined) : undefined));
      const all = [{ text: r.text, where: 'script' }, ...r.layers.map((q, i) => ({ text: q.text, where: `couche ${i + 1}` }))];
      const found = extractIocs((function* () { for (const s of all) for (let k = 0; k < s.text.length; k += 3840) yield { text: s.text.slice(k, k + 4096), where: s.where }; })(), {});
      const cut = (s: string) => (s.length > a.limit ? `${s.slice(0, a.limit)}\n… (${s.length - a.limit} caractères de plus : limit=… ou layer=…)` : s);
      if (a.out) {
        const o = c.session.path(a.out);
        if (existsSync(o)) throw new InputError(`« ${o} » existe déjà : choisissez un autre nom.`);
        c.session.need('write', 'l’écriture du script désobscurci');
        writeNew(o, [r.text, ...r.layers.map((q, i) => `\n\n${'#'.repeat(8)} couche ${i + 1} (${q.kind}, ${q.lang}) ${'#'.repeat(8)}\n${q.text}`)].join(''));
      }
      if (a.layer !== undefined) { const q = a.layer === 0 ? { text: r.text } : r.layers[a.layer - 1]; if (!q) throw new InputError(`Couche ${a.layer} absente (${r.layers.length} couche(s)).`); return { text: cut(q.text), data: { couche: a.layer, texte: q.text } }; }
      const data: any = {
        source: name, langage: r.lang, passes: r.passes,
        comportements: r.behaviors.length ? r.behaviors : 'aucun comportement notable reconnu',
        couches: r.layers.length ? r.layers.map((q, i) => ({ n: i + 1, origine: q.kind, langage: q.lang, profondeur: q.depth, taille: q.text.length, apercu: q.text.replace(/\s+/g, ' ').slice(0, 120) })) : 'aucune charge décodée',
        indicateurs: found.iocs.length ? found.iocs.slice(0, 60).map((q) => ({ type: q.type, valeur: q.value, ou: q.where })) : 'aucun',
        ...(a.out ? { fichier: c.session.path(a.out) } : {}),
        script: cut(r.text),
      };
      return { data, limits: [...(cutNote ? [cutNote] : []), ...r.notes, ...(found.iocs.length > 60 ? [`${found.iocs.length} indicateurs, 60 affichés (iocs pour la liste complète)`] : [])], next: r.layers.length ? ['deobfuscate layer=1', 'iocs', 'transform'] : ['iocs'] };
    },
    writes: true,
  },
  {
    name: 'iocs', group: 'triage', title: 'Indicateurs de compromission', core: true,
    desc: 'Indicateurs tirés de la cible ou d’un dossier : URL, domaines, IPv4/IPv6, courriels, clés de registre, chemins, mutex, tubes nommés, agents HTTP, portefeuilles (Bitcoin vérifiés par somme de contrôle, Ethereum, Monero), empreintes, CVE, y compris dans les chaînes masquées par XOR, construites sur la pile ou codées en Base64. Infrastructure bénigne et adresses privées écartées. Exports CSV, JSON, STIX 2.1 et règles Suricata.',
    input: { target: TARGET, path: t.str('dossier à analyser (au lieu de la cible)'), type: t.str(`types à garder, séparés par des virgules (${TYPES.join(', ')})`), format: t.oneOf(['table', 'csv', 'json', 'stix', 'misp', 'suricata'] as const, 'présentation ou export', { def: 'table' }), defang: t.bool('neutraliser les valeurs (hxxp://, [.]) pour les partager sans lien actif', { def: false }), private: t.bool('garder les adresses IP privées ou réservées', { def: false }), benign: t.bool('garder l’infrastructure bénigne (Microsoft, autorités de certification, W3C…)', { def: false }), hidden: t.bool('chercher aussi dans les chaînes masquées (XOR, pile, Base64)', { def: true }), limit: t.int('valeurs affichées par type', { def: 200, min: 1, max: 100000 }), max: t.int('fichiers au plus (dossier)', { def: 2000, min: 1, max: 100000 }), out: t.str('fichier d’export (csv, json, stix ou suricata)') },
    slow: true,
    run: (a, c) => {
      const keep = a.type ? new Set(String(a.type).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) : null;
      if (keep) for (const k of keep) if (!TYPES.includes(k)) throw new InputError(`Type inconnu « ${k} » : ${TYPES.join(', ')}.`);
      let found: ReturnType<typeof extractIocs>, name: string, sha: string, file: any = undefined;
      const capNotes: string[] = [];
      if (a.path) {
        const root = c.session.path(a.path);
        if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Dossier introuvable : ${root}`);
        const w = walkDir(root, a.max), list = w.files;
        let read = 0;
        const failed: string[] = [];
        found = extractIocs((function* () { for (let i = 0; i < list.length; i++) { if (c.signal.aborted) return; c.progress(i, list.length, relative(root, list[i])); yield* fileStrings(list[i], relative(root, list[i]) || basename(list[i]), (why) => failed.push(why)); read++; } })(), { priv: a.private, benign: a.benign });
        capNotes.push(...walkLimits(w, a.max), ...(failed.length ? [`${failed.length} fichier(s) illisible(s) ou lu(s) en partie : ${failed.join(', ')}`] : []), ...(read < list.length ? [`analyse interrompue avant la fin : ${list.length - read} fichier(s) sur ${list.length} non lus`] : []));
        // Nom du dossier seul : un export partagé ne montre pas les chemins de la machine
        name = basename(root) || root; sha = '-';
      } else {
        const x = c.target();
        name = x.name; sha = x.sha256;
        file = { nom: x.name, md5: x.hashes.md5, sha1: x.hashes.sha1, sha256: x.sha256, ...(x.isNative && x.program.pe?.imphash ? { imphash: x.program.pe.imphash } : {}) };
        found = extractIocs(sources(x, a.hidden, capNotes), { priv: a.private, benign: a.benign });
      }
      let list = found.iocs.filter((q) => !keep || keep.has(q.type));
      list.sort((m, n) => TYPES.indexOf(m.type) - TYPES.indexOf(n.type) || n.count - m.count || m.value.localeCompare(n.value));
      const counts: Record<string, number> = {};
      for (const q of list) counts[q.type] = (counts[q.type] ?? 0) + 1;
      const notes = [...capNotes, ...(found.hidden.benin ? [`${found.hidden.benin} valeur(s) d’infrastructure bénigne écartée(s) (benign=true pour les voir)`] : []), ...(found.hidden.reserve ? [`${found.hidden.reserve} adresse(s) privée(s) ou réservée(s) écartée(s) (private=true)`] : [])];
      if (a.format !== 'table') {
        const withFile: Ioc[] = file ? [...list, { type: 'empreinte', value: file.sha256, where: 'fichier analysé', context: file.nom, count: 1 }] : list;
        const text = a.format === 'csv' ? toCsv(list, a.defang) : a.format === 'stix' ? toStix(withFile, { name, sha256: sha }) : a.format === 'misp' ? toMisp(list, file ? { name, md5: file.md5, sha1: file.sha1, sha256: file.sha256, ...(file.imphash ? { imphash: file.imphash } : {}) } : { name }) : a.format === 'suricata' ? toSuricata(list) : JSON.stringify({ source: name, ...(file ? { fichier: file } : {}), indicateurs: list.map((q) => ({ type: q.type, valeur: a.defang ? defang(q.type, q.value) : q.value, occurrences: q.count, emplacement: q.where, ...(q.note ? { remarque: q.note } : {}), contexte: q.context })) }, null, 2) + '\n';
        if (a.out) {
          const o = c.session.path(a.out);
          if (existsSync(o)) throw new InputError(`« ${o} » existe déjà : choisissez un autre nom.`);
          c.session.need('write', 'l’export des indicateurs');
          writeNew(o, text);
          return { data: { fichier: o, format: a.format, indicateurs: list.length, par_type: counts }, limits: notes, noEvidence: true };
        }
        return { text, data: { format: a.format, indicateurs: list.length }, limits: notes };
      }
      if (a.out) throw new InputError('out= demande un format d’export : format=csv, json, stix, misp ou suricata.');
      const by: Record<string, any[]> = {};
      for (const q of list) { const l = (by[q.type] ??= []); if (l.length < a.limit) l.push({ valeur: a.defang ? defang(q.type, q.value) : q.value, occurrences: q.count, emplacement: q.where, ...(q.note ? { remarque: q.note } : {}) }); }
      const over = Object.entries(counts).filter(([, n]) => n > a.limit).map(([k, n]) => `${k} : ${n} valeurs, ${a.limit} affichées (limit)`);
      return { data: { ...(file ? { fichier: file } : { dossier: name }), total: list.length, par_type: counts, ...(list.length ? by : { resultat: 'aucun indicateur' }) }, limits: [...notes, ...over], next: ['iocs format=stix', 'iocs format=misp', 'iocs format=suricata', 'yara_gen'] };
    },
    writes: true,
  },
];
