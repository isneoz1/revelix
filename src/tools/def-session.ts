// Outils de session, preuves, questions ouvertes et connaissances.
import { t, InputError } from '../core/schema.ts';
import type { Registry, Tool } from '../core/registry.ts';
import { human, entropy, hexdump, parsePattern, findPattern } from '../util/bin.ts';
import { tokens } from '../core/render.ts';
import { GROUPS } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { isCore } from '../formats/crash.ts';
import { isUpx } from '../archive/upx.ts';
import { strip, type CType } from '../native/ctypes.ts';
import { stringAt } from '../native/strings.ts';
import { VERSION } from '../core/version.ts';
import { denoAt } from '../formats/deno.ts';
import { packedOf } from '../archive/archive.ts';
import type { Packed } from '../formats/packed.ts';
import { writeNew } from '../util/write.ts';

/** Valeur d'un type C lue en mémoire : champs, éléments, pointeurs résolus, énumérations nommées. */
function typedValue(x: Target, at: number, t0: CType, depth: number, budget: { n: number }): any {
  const p = x.program, db = p.types, t = strip(t0), le = p.arch.le;
  if (++budget.n > 4000) return '…';
  const bytes = (n: number) => p.read(at, n);
  const int = (n: number, signed: boolean): number | string => {
    const b = bytes(n);
    if (!b || b.length < n) return '(non mappé)';
    const dv = new DataView(b.buffer, b.byteOffset, n);
    if (n === 1) return signed ? dv.getInt8(0) : dv.getUint8(0);
    if (n === 2) return signed ? dv.getInt16(0, le) : dv.getUint16(0, le);
    if (n === 4) return signed ? dv.getInt32(0, le) : dv.getUint32(0, le);
    if (n === 8) { const v = signed ? dv.getBigInt64(0, le) : dv.getBigUint64(0, le); return v >= -(2n ** 53n) && v <= 2n ** 53n ? Number(v) : '0x' + BigInt.asUintN(64, v).toString(16); }
    return '0x' + Buffer.from(b).toString('hex');
  };
  switch (t.k) {
    case 'void': return null;
    case 'base': {
      if (t.meta === 'float') { const b = bytes(t.size); if (!b || b.length < t.size) return '(non mappé)'; const dv = new DataView(b.buffer, b.byteOffset, t.size); return t.size === 4 ? dv.getFloat32(0, le) : t.size === 8 ? dv.getFloat64(0, le) : '0x' + Buffer.from(b).toString('hex'); }
      if (t.meta === 'bool') return int(t.size, false) !== 0;
      const v = int(t.size, t.meta === 'int');
      if (t.char && typeof v === 'number' && v >= 0x20 && v < 0x7f) return `${v} '${String.fromCharCode(v)}'`;
      return typeof v === 'number' && t.meta !== 'int' && v > 9 ? `0x${v.toString(16)}` : v;
    }
    case 'enum': { const v = int(t.size, t.signed); if (typeof v !== 'number') return v; const hit = t.values.find(([, k]) => Number(k) === v); return hit ? `${hit[0]} (${v})` : v; }
    case 'ptr': {
      const v = p.ptr(at);
      if (v <= 0) return v === 0 ? 'NULL' : '(non mappé)';
      const to = strip(t.to), out: any = { valeur: p.fmt(v) };
      if (p.mapped(v)) {
        const nm = p.displayName(v) ?? (x.analysis.funcs.has(v) ? x.analysis.nameOf(v) : undefined);
        if (nm) out.vers = nm;
        if (to.k === 'base' && (to.char || to.utf) || to.k === 'void') { const s = stringAt(p, v, 1, 400); if (s) out.chaine = s.text; }
        if (to.k === 'struct' && to.complete && depth < 1 && db.size(to) && db.size(to) <= 512) out.cible = typedValue(x, v, to, depth + 1, budget);
      } else out.vers = '(hors image)';
      return out;
    }
    case 'array': {
      const of = strip(t.of), sz = db.size(of), n = Math.max(0, t.n);
      if (of.k === 'base' && (of.char || of.utf) && sz <= 4) {
        const b = bytes(n * sz);
        if (!b) return '(non mappé)';
        const s = sz === 1 ? Buffer.from(b).toString('latin1') : sz === 2 ? Buffer.from(b).toString('utf16le') : [...Array(Math.floor(b.length / 4))].map((_, i) => String.fromCodePoint(Math.min(0x10ffff, new DataView(b.buffer, b.byteOffset).getUint32(i * 4, le)))).join('');
        return s.replace(/\0[\s\S]*$/, '');
      }
      const out: any[] = [];
      for (let i = 0; i < Math.min(n, 256); i++) out.push(typedValue(x, at + i * sz, of, depth, budget));
      if (n > 256) out.push(`… ${n - 256} éléments de plus`);
      return out;
    }
    case 'struct': {
      if (!t.complete) return '(structure incomplète)';
      const out: any = {};
      for (const f of t.fields) {
        const name = f.name || `champ_${f.off.toString(16)}`;
        if (f.bits) { const sz = db.size(f.type), v = int(sz, false); out[name] = typeof v === 'number' ? Math.floor(v / 2 ** (f.bitOff ?? 0)) % 2 ** f.bits : v; continue; }
        out[name] = typedValue(x, at + f.off, f.type, depth, budget);
      }
      return out;
    }
    case 'func': return `(code à ${p.fmt(at)})`;
    default: return null;
  }
}

export const TARGET = t.str('cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante');

/** Identité courte d'une cible. */
export function identity(x: Target): any {
  const d: any = { id: x.id, nom: x.name, type: `${x.ident.type} — ${x.ident.desc}`, taille: `${x.data.length} octets (${human(x.data.length)})`, sha256: x.sha256 };
  if (x.isNative) {
    try {
      const p = x.program;
      d.architecture = `${p.arch.display}, ${p.arch.bits} bits, ${p.arch.le ? 'petit' : 'gros'}-boutiste (${p.arch.lang})`;
      d.base = p.fmt(p.imageBase);
      if (p.entry !== undefined) d.entree = p.fmt(p.entry);
      d.segments = p.segs.length; d.imports = p.imports.length; d.exports = p.exports.length;
    } catch (e: any) { d.remarque = e.message; }
  }
  return d;
}
const NEXT: Record<string, string[]> = {
  pe: ['inspect', 'functions', 'strings', 'decompile'], elf: ['inspect', 'functions', 'strings', 'decompile'], macho: ['inspect', 'functions', 'strings', 'decompile'], dotnet: ['dotnet'], class: ['java'], jar: ['java'], apk: ['android'], dex: ['android'], pyc: ['python'], wasm: ['wasm'], zip: ['unpack'], sqlite: ['sqlite'],
  aar: ['java'], war: ['java'], aab: ['android'], axml: ['android'], arsc: ['android'], ipa: ['ios'], pdb: ['pdb'], swf: ['swf', 'swf view=classes', 'unpack'], ppdb: ['pdb', 'pdb view=functions'], llvmbc: ['llvm', 'llvm view=functions'], llvmbcw: ['llvm'], lua: ['lua'], luac: ['lua'], luajit: ['lua'], hermes: ['hermes'], beam: ['beam'], evm: ['evm'], il2cpp: ['il2cpp'], js: ['js'], ts: ['js'], pdf: ['pdf'], ole: ['ole', 'deobfuscate'], doc: ['ole', 'deobfuscate'], xls: ['ole', 'deobfuscate'], ppt: ['ole'], docx: ['ole', 'deobfuscate'], xlsx: ['ole'], pptx: ['ole'], pcap: ['pcap'], pcapng: ['pcap'], uefi: ['uefi'], evtx: ['windows_artifact'], lnk: ['windows_artifact'], regf: ['windows_artifact'], minidump: ['windows_artifact'], gguf: ['model'], safetensors: ['model'], onnx: ['model'], har: ['har'], openapi: ['har'], graphql: ['har'], v8cache: ['v8cache'], bplist: ['decode'], plist: ['decode'], pem: ['decode'], cbor: ['decode'], javaser: ['decode'], pickle: ['decode'],
  mitm: ['har', 'endpoints'],
  powershell: ['deobfuscate', 'iocs'], batch: ['deobfuscate', 'iocs'], vbs: ['deobfuscate', 'iocs'], qlog: ['har'], saz: ['har', 'endpoints'],
  spirv: ['gpu', 'gpu view=code'], dxbc: ['gpu'], metallib: ['gpu'], gpuobj: ['gpu'], fatbin: ['gpu'], ptx: ['gpu'], sigrok: ['signal'], vcd: ['signal'], nib: ['apple_resources'], bom: ['apple_resources'], hap: ['harmony'], abc: ['harmony', 'harmony view=classes'], png: ['image_diff other=…'],
  onenote: ['decode', 'unpack', 'iocs'], a3x: ['decode', 'unpack', 'iocs'], innosetup: ['decode', 'unpack'], glb: ['decode', 'unpack'], ktx: ['decode', 'unpack'], dds: ['decode', 'unpack'], bink: ['decode', 'unpack'], vkcache: ['decode'], labview: ['decode', 'unpack'], auditd: ['decode', 'iocs'], k8saudit: ['decode', 'iocs'],
  md: ['decode', 'unpack', 'functions', 'decompile'], n64: ['decode', 'unpack', 'functions', 'decompile'], nds: ['decode', 'unpack', 'functions'], xar: ['package', 'unpack'], esp: ['firmware', 'functions', 'strings'],
};
/** Cas qui priment sur le type : exécutable paqueté, installeur, vidage mémoire. */
function special(x: Target): string[] | null {
  if (isCore(x.data)) return ['windows_artifact', 'find_keys', 'iocs', 'strings'];
  if ((x.ident.type === 'pe' || x.ident.type === 'elf' || x.ident.type === 'macho') && denoAt(x.data) >= 0) return ['decode', 'unpack', 'triage'];
  if (x.ident.type === 'pe' || x.ident.type === 'elf') { if (isUpx(x.data)) return ['unpack action=open', 'inspect', 'triage']; if (x.data.indexOf('NullsoftInst', 0, 'latin1') > 0) return ['unpack', 'extract_firmware out=…', 'triage']; }
  return null;
}
const CAT: Record<string, string[]> = { archive: ['unpack', 'scan_embedded'], filesystem: ['unpack', 'extract_firmware'], firmware: ['extract_firmware', 'scan_embedded', 'cpu_guess'] };

export const sessionTools: Tool[] = [
  {
    name: 'open', group: 'session', title: 'Ouvrir une cible', core: true,
    desc: 'Ouvre un fichier (tout format) : identité, empreintes, architecture et étapes conseillées. Binaire brut : préciser lang (ex. ARM:LE:32:Cortex) et base.',
    input: { path: t.req('chemin du fichier'), arch: t.str('tranche d’un Mach-O universel (arm64, x86_64)'), lang: t.str('langage SLEIGH pour un binaire brut (voir languages)'), base: t.int('adresse de base d’un binaire brut'), entry: t.int('point d’entrée d’un binaire brut') },
    run: (a, c) => {
      const x = c.session.open(a.path, Object.fromEntries(Object.entries({ arch: a.arch, lang: a.lang, base: a.base, entry: a.entry }).filter(([, v]) => v !== undefined)));
      const known = c.session.db.notes(x.sha256).length;
      // Application emportée (Bun, pkg, nexe, Node SEA, .NET single-file, AutoIt, AutoHotkey, Inno Setup, Burn, PS2EXE) : dite dès
      // l'ouverture. Un programme Delphi (formulaires) ou les ressources d'un assemblage .NET n'en sont pas une.
      let pk: Packed | null = null;
      if (/^(pe|elf|macho|dotnet)$/.test(x.ident.type)) try { pk = packedOf(x.data, x.ident.type); if (pk?.kind === 'ressources .NET' || pk?.kind === 'Delphi') pk = null; } catch { pk = null; }
      return { data: { ...identity(x), entropie: entropy(x.data.subarray(0, 8 << 20)), ...(pk ? { application_emportee: { forme: pk.kind, fichiers: pk.files.length, ...(pk.anomalies.length ? { anomalies: pk.anomalies.length } : {}) } } : {}), ...(known ? { annotations: `${known} annotation(s) retrouvée(s) d’une session précédente` } : {}) }, next: (pk ? ['decode', 'unpack', 'triage'] : null) ?? special(x) ?? NEXT[x.ident.type] ?? (x.isNative ? NEXT.elf : CAT[x.ident.category] ?? ['identify', 'strings', 'scan_embedded', 'cpu_guess']) };
    },
  },
  { name: 'targets', group: 'session', title: 'Cibles', core: true, desc: 'Liste les cibles ouvertes et celles déjà vues.', input: { known: t.bool('inclure les cibles des sessions passées', { def: false }) }, run: (a, c) => ({ data: { ouvertes: [...c.session.targets.values()].map((x) => ({ id: x.id, nom: x.name, type: x.ident.type, taille: x.data.length, courante: x === c.session.current, analysee: x.analyzed })), ...(a.known ? { connues: c.session.db.targets().map((x) => ({ nom: x.name, type: x.kind, sha: x.sha.slice(0, 12), chemin: x.path })) } : {}) } }) },
  { name: 'close', group: 'session', title: 'Fermer une cible', desc: 'Ferme une cible et libère sa mémoire (annotations et preuves conservées).', input: { target: TARGET }, run: (a, c) => { const x = c.target(); c.session.close(x.id); return { data: { ferme: x.name } }; } },
  { name: 'status', group: 'session', title: 'État', desc: 'État de Revelix : cibles, base de connaissances, moteurs, politique.', input: {}, run: (_a, c) => ({ data: { version: VERSION, node: process.version, cibles: c.session.targets.size, base: c.session.db.stats(), politique: c.session.policy, memoire: human(process.memoryUsage().rss), fichier: c.session.db.path } }) },
  {
    name: 'identify', group: 'triage', title: 'Identifier', core: true, desc: 'Identifie un fichier ou un dossier entier : format, empreintes, entropie.', input: { target: TARGET, path: t.str('dossier à inventorier'), limit: t.int('nombre maximal de fichiers', { def: 200 }) },
    run: async (a, c) => {
      if (!a.path) { const x = c.target(); return { data: { ...identity(x), ...x.hashes, entropie: entropy(x.data.subarray(0, 16 << 20)) } }; }
      const { readdirSync, statSync, openSync, readSync, closeSync } = await import('node:fs');
      const { join, relative } = await import('node:path');
      const { identify } = await import('../formats/identify.ts');
      const root = c.session.path(a.path), out: any[] = [];
      const walk = (d: string, depth: number) => {
        for (const n of readdirSync(d)) {
          if (out.length >= a.limit || depth > 12) return;
          const p = join(d, n);
          let st; try { st = statSync(p); } catch { continue; }
          if (st.isDirectory()) { walk(p, depth + 1); continue; }
          const b = Buffer.alloc(Math.min(st.size, 1 << 20)), fd = openSync(p, 'r');
          try { readSync(fd, b, 0, b.length, 0); } finally { closeSync(fd); }
          const i = identify(b, n);
          out.push({ fichier: relative(root, p), type: i.type, description: i.desc, taille: st.size });
        }
      };
      if (statSync(root).isDirectory()) walk(root, 0); else throw new InputError('« path » doit être un dossier ; pour un fichier, utilisez target.');
      return { data: out, limits: out.length >= a.limit ? [`liste limitée à ${a.limit} fichiers`] : [] };
    },
  },
  {
    name: 'read', group: 'data', title: 'Lire des octets', core: true, desc: 'Lit la mémoire ou le fichier : hexadécimal, entiers, chaînes, pointeurs ; ou applique un type C à l’adresse (type=« IMAGE_DOS_HEADER », « struct foo[4] »…) et montre chaque champ.', input: { target: TARGET, at: t.req('adresse, nom, ou file:0x… (décalage dans le fichier)'), size: t.int('octets', { def: 128, min: 1, max: 65536 }), as: t.oneOf(['hex', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64', 'ptr', 'string', 'utf16', 'base64'], 'interprétation', { def: 'hex' }), type: t.str('type C appliqué à l’adresse (struct, union, tableau, pointeur, énumération…) ; types définis par « types » ou connus (Win32, libc, JNI)') },
    run: (a, c) => {
      const x = c.target();
      if (a.type) {
        if (!x.isNative || /^(?:file|off|fichier):/i.test(a.at)) throw new InputError('type= s’applique à une adresse d’une cible native (PE, ELF, Mach-O, binaire brut).');
        const p = x.program, at = x.addr(a.at);
        let ty: CType;
        try { ty = p.types.parseType(a.type); } catch (e: any) { throw new InputError(`Type illisible « ${a.type} » : ${e.message}`); }
        const size = p.types.size(ty);
        if (!size) throw new InputError(`Type « ${a.type} » de taille inconnue (déclaration incomplète ?). Définir la structure avec « types ».`);
        if (!p.read(at, Math.min(size, 1))) throw new InputError(`Adresse ${p.fmt(at)} non mappée.`);
        return { data: { adresse: p.fmt(at), type: p.types.fmt(ty), taille: size, valeur: typedValue(x, at, ty, 0, { n: 0 }) } };
      }
      const fo = /^(?:file|off|fichier):/i.test(a.at) || !x.isNative;
      if (fo) {
        const o = Number(String(a.at).replace(/^\w+:/, ''));
        const b = x.data.subarray(o, o + a.size);
        if (!b.length) throw new InputError('Décalage hors du fichier.');
        return { text: a.as === 'base64' ? Buffer.from(b).toString('base64') : a.as === 'string' ? Buffer.from(b).toString('utf8') : hexdump(b, o) };
      }
      const p = x.program, at = x.addr(a.at), b = p.read(at, a.size);
      if (!b) throw new InputError(`Adresse ${p.fmt(at)} non mappée.`);
      if (a.as === 'hex') return { text: hexdump(b, p.va(at)) };
      if (a.as === 'string') return { text: p.cstr(at, a.size) };
      if (a.as === 'utf16') return { text: p.wstr(at, a.size) };
      if (a.as === 'base64') return { text: Buffer.from(b).toString('base64') };
      if (a.as === 'ptr') { const out: any[] = []; for (let i = 0; i + p.psize <= b.length; i += p.psize) { const v = p.ptr(at + i); out.push({ adresse: p.fmt(at + i), valeur: p.fmt(Math.max(0, v)), vers: v > 0 && p.mapped(v) ? x.analysis.nameOf(v) : '' }); } return { data: out }; }
      const n = { u8: 1, u16: 2, u32: 4, u64: 8, f32: 4, f64: 8 }[a.as as 'u8'], dv = new DataView(b.buffer, b.byteOffset, b.length), le = p.arch.le, v: any[] = [];
      for (let i = 0; i + n <= b.length; i += n) v.push(a.as === 'u8' ? b[i] : a.as === 'u16' ? dv.getUint16(i, le) : a.as === 'u32' ? dv.getUint32(i, le) : a.as === 'u64' ? '0x' + dv.getBigUint64(i, le).toString(16) : a.as === 'f32' ? dv.getFloat32(i, le) : dv.getFloat64(i, le));
      return { data: { adresse: p.fmt(at), valeurs: v } };
    },
  },
  {
    name: 'search_bytes', group: 'data', title: 'Chercher des octets', desc: 'Cherche un motif hexadécimal (?? = libre), un texte ASCII/UTF-16 ou un entier dans le fichier.', input: { target: TARGET, hex: t.str('motif, ex. « 48 8b ?? 05 »'), text: t.str('texte'), utf16: t.bool('texte en UTF-16', { def: false }), limit: t.int('résultats', { def: 50 }) },
    run: (a, c) => {
      const x = c.target();
      if (!a.hex && !a.text) throw new InputError('Indiquez hex ou text.');
      const pat = a.hex ? parsePattern(a.hex) : { bytes: Buffer.from(a.text, a.utf16 ? 'utf16le' : 'utf8'), mask: new Uint8Array(Buffer.byteLength(a.text, a.utf16 ? 'utf16le' : 'utf8')).fill(0xff) };
      const out: any[] = [];
      for (let i = 0; out.length < a.limit;) { const o = findPattern(x.data, pat, i); if (o < 0) break; const ad = x.isNative ? x.program.fromFileOff(o) : -1; const f = ad >= 0 && x.analyzed ? x.analysis.containing(ad) : undefined; out.push({ decalage: '0x' + o.toString(16), adresse: ad >= 0 ? x.program.fmt(ad) : '', fonction: f ? x.analysis.display(f) : '', octets: x.data.subarray(o, o + Math.min(16, pat.bytes.length + 8)).toString('hex') }); i = o + 1; }
      return { data: out.length ? out : 'aucune occurrence' };
    },
  },
  {
    name: 'evidence', group: 'knowledge', title: 'Preuves', core: true, desc: 'Relit une preuve (ev_…) par morceaux, ou liste les preuves de la cible.', input: { id: t.str('identifiant ev_…'), offset: t.int('décalage en caractères', { def: 0 }), size: t.int('caractères', { def: 24000 }), tool: t.str('filtrer par outil'), target: TARGET, limit: t.int('nombre', { def: 40 }) },
    run: (a, c) => {
      if (!a.id) { let sha: string | undefined; try { sha = c.target().sha256; } catch { /* toutes */ } return { data: c.session.db.listEvidence(sha, a.limit, a.tool).map((e) => ({ id: e.id, outil: e.tool, args: JSON.stringify(e.args).slice(0, 90), date: new Date(e.ts).toISOString().slice(0, 19), taille: e.size })), noEvidence: true }; }
      const e = c.session.db.evidence(a.id);
      if (!e) throw new InputError(`Preuve inconnue : ${a.id}`);
      const body = typeof e.result === 'string' ? e.result : JSON.stringify(e.result, null, 1);
      return { text: `${a.id} · ${e.tool} ${JSON.stringify(e.args)} · sha256 ${e.sha} · ${new Date(e.ts).toISOString()}\n${body.slice(a.offset, a.offset + a.size)}${body.length > a.offset + a.size ? `\n[reste ${body.length - a.offset - a.size} caractères, offset ${a.offset + a.size}]` : ''}`, noEvidence: true };
    },
  },
  { name: 'evidence_export', group: 'knowledge', title: 'Exporter les preuves', writes: true, desc: 'Écrit un lot JSON de toutes les preuves, annotations et questions de la cible.', input: { target: TARGET, path: t.req('fichier de sortie') }, run: async (a, c) => { const x = c.target(), db = c.session.db, { existsSync } = await import('node:fs'); const f = c.session.path(a.path); if (existsSync(f)) throw new InputError(`« ${f} » existe déjà : choisissez un autre nom.`); c.session.need('write', 'l’export'); const ev = db.listEvidence(x.sha256, 100000).map((e) => db.evidence(e.id)); writeNew(f, JSON.stringify({ format: 'revelix-evidence-1', target: { name: x.name, ...x.hashes, size: x.data.length, type: x.ident }, evidence: ev, notes: db.notes(x.sha256), unknowns: db.unknowns(x.sha256) }, null, 1)); return { data: { fichier: f, preuves: ev.length }, noEvidence: true }; } },
  { name: 'unknown', group: 'knowledge', title: 'Questions ouvertes', core: true, desc: 'Registre des questions non résolues : ajouter, résoudre, lister.', input: { target: TARGET, add: t.str('nouvelle question'), id: t.int('question à mettre à jour'), status: t.oneOf(['ouverte', 'résolue', 'abandonnée'], 'nouvel état'), resolution: t.str('réponse'), evidence: t.str('preuve ev_…') }, run: (a, c) => { const x = c.target(), db = c.session.db; if (a.add) return { data: { id: db.addUnknown(x.sha256, a.add) }, noEvidence: true }; if (a.id !== undefined) { if (a.evidence && !db.evidence(a.evidence)) throw new InputError(`Preuve inconnue : ${a.evidence}`); if (a.status === 'résolue' && !a.resolution) throw new InputError('Une question résolue doit indiquer « resolution ».'); if (!db.updateUnknown(a.id, a.status ?? 'ouverte', a.resolution, a.evidence)) throw new InputError('Question inconnue.'); } return { data: db.unknowns(x.sha256).map((u) => ({ id: u.id, etat: u.status, question: u.question, reponse: u.resolution, preuve: u.evidence })), noEvidence: true }; } },
];

export function metaTools(reg: Registry): Tool[] {
  return [
    { name: 'tools', group: 'session', title: 'Catalogue', desc: 'Liste tous les outils par groupe.', input: { group: t.str('groupe') }, run: (a) => ({ text: Object.entries(GROUPS).filter(([g]) => !a.group || g === a.group).map(([g, n]) => { const l = reg.list((x) => x.group === g); return l.length ? `## ${n} (${g})\n${l.map((x) => `- ${x.name} — ${x.desc}`).join('\n')}` : ''; }).filter(Boolean).join('\n\n') }) },
    { name: 'catalog_size', group: 'session', hidden: true, title: 'Taille', desc: 'Taille du catalogue en jetons.', input: {}, run: () => { const s = JSON.stringify(reg.list((x) => !!x.core).map((x) => ({ name: x.name, description: x.desc, inputSchema: reg.schema(x) }))); return { data: { jetons: tokens(s) } }; } },
  ];
}
