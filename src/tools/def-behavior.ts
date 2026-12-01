// Comportement à l'exécution : appels système directs du code, et scripts prêts à lancer pour observer des fonctions
// (Frida pour le natif et Java/Android, GDB, LLDB) — le pont entre l'analyse statique et l'observation.
import { existsSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { findSyscalls, SENSITIVE } from '../native/syscalls.ts';
import { androidClasses } from './def-managed.ts';
import { writeNew } from '../util/write.ts';

// ───── hooks ─────
type Kind = 's' | 'w' | 'i' | 'p';
interface NativeHook { off: number; addr: string; name: string; kinds: Kind[] }
/** Nature d'un paramètre C d'après son type : chaîne étroite, large, entier, ou pointeur. */
function kindOf(ty: string): Kind {
  const s = ty.replace(/\bconst\b|\s+/g, ' ').trim().toLowerCase();
  if (/^(?:char|signed char|unsigned char|lpcstr|lpstr|pcstr|pstr)\s*\*?$|^(?:lpcstr|lpstr)$/.test(s) || /\bchar \*$/.test(s)) return 's';
  if (/wchar_t \*$|^(?:lpcwstr|lpwstr|pcwstr|pwstr|wchar \*)$/.test(s)) return 'w';
  if (/^(?:int|unsigned int|long|unsigned long|short|unsigned short|bool|_bool|dword|word|byte|uint|int32_t|uint32_t|int16_t|uint16_t|size_t|ssize_t|hresult|ntstatus|socket|ulong)$/.test(s)) return 'i';
  return 'p';
}
/** Fonctions natives à suivre : celles demandées, sinon les exportations (ou le point d'entrée). */
function nativeHooks(x: Target, at: string[] | undefined, argc: number): { hooks: NativeHook[]; notes: string[] } {
  const p = x.program, an = x.analysis, notes: string[] = [], picked: { addr: number; name: string }[] = [];
  if (at?.length) for (const a of at) { const ad = x.addr(a), f = an.funcs.get(ad) ?? an.containing(ad); picked.push({ addr: f?.addr ?? ad, name: f ? an.display(f) : a }); }
  else {
    const ex = p.exports.filter((e) => e.addr && p.isExec(e.addr)).slice(0, 60);
    if (ex.length) picked.push(...ex.map((e) => ({ addr: e.addr!, name: e.name })));
    else if (p.entry !== undefined) picked.push({ addr: p.entry, name: 'entry' });
    if (p.exports.length > 60) notes.push(`${p.exports.length} exportations : 60 suivies (at= pour en choisir)`);
  }
  const hooks = picked.map(({ addr, name }) => {
    const proto = p.types.func(name.replace(/^_+/, '')) ?? p.types.func(name), params = proto?.params ?? [];
    const kinds: Kind[] = params.length ? params.slice(0, 8).map((q: any) => kindOf(p.types.fmt(q.type ?? q))) : Array<Kind>(argc).fill('p');
    if (params.length > 8) notes.push(`${name} : ${params.length} paramètres, les 8 premiers montrés`);
    else if (!proto) notes.push(`${name} : prototype inconnu, ${argc} argument(s) montré(s) comme valeurs brutes (args= pour en changer le nombre)`);
    return { off: addr - p.imageBase, addr: p.fmt(addr), name, kinds };
  });
  return { hooks, notes };
}
const js = (v: unknown) => JSON.stringify(v);
function fridaNative(mod: string, hooks: NativeHook[]): string {
  return `// Généré par Revelix : ${hooks.length} fonction(s) de ${mod} suivie(s) (arguments à l'entrée, valeur de retour).
// Usage : frida -l hooks.js -f ./programme   (ou -n nom / -p pid ; -U pour un appareil Android)
const MOD = ${js(mod)};
const show = (p, k) => { try { return k === 's' ? JSON.stringify(p.readUtf8String()) : k === 'w' ? JSON.stringify(p.readUtf16String()) : k === 'i' ? String(p.toInt32()) : String(p); } catch (e) { return String(p); } };
const HOOKS = [
${hooks.map((h) => `  [${'0x' + h.off.toString(16)}, ${js(h.name)}, ${js(h.kinds)}], // ${h.addr}`).join('\n')}
];
function install(m) {
  for (const [off, name, kinds] of HOOKS) {
    try {
      Interceptor.attach(m.base.add(off), {
        onEnter(args) { this.s = name + '(' + kinds.map((k, i) => show(args[i], k)).join(', ') + ')'; },
        onLeave(ret) { console.log('[revelix] ' + this.s + ' = ' + ret); },
      });
    } catch (e) { console.log('[revelix] ' + name + ' : ' + e); }
  }
  console.log('[revelix] ' + HOOKS.length + ' fonction(s) suivie(s) dans ' + m.name + ' (base ' + m.base + ')');
}
const m = Process.findModuleByName(MOD);
if (m) install(m);
else { const t = setInterval(() => { const q = Process.findModuleByName(MOD); if (q) { clearInterval(t); install(q); } }, 100); }
`;
}
const ARGREG: Record<string, string[]> = { x64: ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'], 'x64-win': ['rcx', 'rdx', 'r8', 'r9'], arm64: ['x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7'], arm: ['r0', 'r1', 'r2', 'r3'], mips: ['a0', 'a1', 'a2', 'a3'], riscv: ['a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7'], ppc: ['r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10'] };
function argRegs(x: Target): string[] | null {
  const p = x.program, l = p.arch.lang.toLowerCase();
  return p.arch.cpu === 'x64' ? ARGREG[p.pe ? 'x64-win' : 'x64'] : p.arch.cpu === 'arm64' ? ARGREG.arm64 : p.arch.cpu === 'arm' ? ARGREG.arm : /^mips/.test(l) ? ARGREG.mips : /^riscv/.test(l) ? ARGREG.riscv : /^powerpc/.test(l) ? ARGREG.ppc : p.arch.cpu === 'x86' ? null : null;
}
function gdbScript(x: Target, mod: string, hooks: NativeHook[]): string {
  const regs = argRegs(x), x86 = x.program.arch.cpu === 'x86';
  return `# Généré par Revelix : ${hooks.length} fonction(s) de ${mod} suivie(s) dans GDB (arguments à chaque appel).
# Usage : gdb -q -x hooks.py --args ./programme arguments…
import gdb
MOD = ${js(mod)}
HOOKS = [
${hooks.map((h) => `    (${'0x' + h.off.toString(16)}, ${js(h.name)}, ${js(h.kinds)}),  # ${h.addr}`).join('\n')}
]
REGS = ${regs ? js(regs) : 'None'}  # ${x86 ? 'i386 : arguments sur la pile' : 'registres des arguments'}

def arg(i):
    if REGS is None:
        return int(gdb.parse_and_eval('*(unsigned int *)($esp + %d)' % (4 * (i + 1))))
    return int(gdb.parse_and_eval('$' + REGS[i])) & 0xffffffffffffffff

def show(v, k):
    try:
        if k == 's':
            return repr(gdb.parse_and_eval('(char *) %d' % v).string(length=200))
        if k == 'i':
            w = v & 0xffffffff
            return str(w - (1 << 32) if w >= (1 << 31) else w)
        return hex(v)
    except gdb.error:
        return hex(v)

class Hook(gdb.Breakpoint):
    def __init__(self, addr, name, kinds):
        super().__init__('*%#x' % addr, internal=True)
        self.label, self.kinds = name, kinds
    def stop(self):
        n = len(self.kinds) if REGS is None else min(len(self.kinds), len(REGS))
        print('[revelix] %s(%s)' % (self.label, ', '.join(show(arg(i), self.kinds[i]) for i in range(n))))
        return False

def base():
    lines = gdb.execute('info proc mappings', to_string=True).splitlines()
    starts = [int(l.split()[0], 16) for l in lines if l.strip().endswith('/' + MOD) or l.strip().endswith(' ' + MOD)]
    return min(starts) if starts else 0

gdb.execute('starti')
b = base()
for off, name, kinds in HOOKS:
    Hook(b + off, name, kinds)
print('[revelix] %d fonction(s) suivie(s) dans %s (base %#x)' % (len(HOOKS), MOD, b))
gdb.execute('continue')
`;
}
function lldbScript(x: Target, mod: string, hooks: NativeHook[]): string {
  const p = x.program;
  return `# Généré par Revelix : ${hooks.length} fonction(s) de ${mod} suivie(s) dans LLDB (arguments à chaque appel, sans arrêt).
# Usage : lldb -s hooks.lldb ./programme   puis   run
${hooks.map((h) => `breakpoint set --shlib ${js(mod)} --address 0x${(p.imageBase + h.off).toString(16)} --auto-continue true --command ${js(`register read ${h.kinds.map((_, i) => `arg${i + 1}`).slice(0, 6).join(' ') || 'arg1'}`)}  # ${h.name}`).join('\n')}
`;
}
/** Type Java au format de Frida : int, java.lang.String, [B, [Ljava.lang.String; */
const fridaType = (d: string): string => { const P: Record<string, string> = { Z: 'boolean', B: 'byte', C: 'char', S: 'short', I: 'int', J: 'long', F: 'float', D: 'double', V: 'void' }; if (d.startsWith('[')) return d.replace(/\//g, '.'); if (P[d]) return P[d]; return d.slice(1, -1).replace(/\//g, '.'); };
function fridaJava(x: Target, at: string[] | undefined): { text: string; count: number; notes: string[] } {
  const all = androidClasses(x), notes: string[] = [], picked: { cls: string; name: string; types: string[] }[] = [];
  const want = at?.length ? at : [];
  if (!want.length) throw new InputError('Indiquez at= : une classe (com.exemple.Classe) ou une méthode (com.exemple.Classe.methode).');
  for (const w of want) {
    const clsName = all.has(`L${w.replace(/\./g, '/')};`) ? w : w.replace(/\.[^.]+$/, ''), meth = clsName === w ? undefined : w.slice(clsName.length + 1);
    const c = all.get(`L${clsName.replace(/\./g, '/')};`);
    if (!c) { notes.push(`classe introuvable : ${clsName}`); continue; }
    for (const m of c.methods) {
      if (m.name === '<clinit>' || (meth && m.name !== meth)) continue;
      picked.push({ cls: clsName, name: m.name === '<init>' ? '$init' : m.name, types: m.params.map(fridaType) });
    }
    if (meth && !c.methods.some((m) => m.name === meth)) notes.push(`méthode introuvable : ${w}`);
  }
  const text = `// Généré par Revelix : ${picked.length} méthode(s) Java suivie(s) (arguments et valeur de retour).
// Usage : frida -U -l hooks.js -f <paquet de l'application>
Java.perform(() => {
  const show = (v) => { try { return v === null || v === undefined ? String(v) : typeof v === 'object' ? String(v) : JSON.stringify(v); } catch (e) { return '?'; } };
  const hook = (cls, name, types) => {
    try {
      const m = Java.use(cls)[name].overload(...types);
      m.implementation = function (...a) { const r = m.call(this, ...a); console.log('[revelix] ' + cls + '.' + name + '(' + a.map(show).join(', ') + ') = ' + show(r)); return r; };
    } catch (e) { console.log('[revelix] ' + cls + '.' + name + ' : ' + e); }
  };
${picked.map((q) => `  hook(${js(q.cls)}, ${js(q.name)}, ${js(q.types)});`).join('\n')}
});
`;
  return { text, count: picked.length, notes };
}

export const behaviorTools: Tool[] = [
  {
    name: 'syscalls', group: 'triage', title: 'Appels système',
    desc: 'Appels système directs du code (sans passer par une bibliothèque) : Linux x86, x86-64, ARM, arm64, MIPS, PowerPC, RISC-V, LoongArch et macOS, nommés d’après les tables officielles du noyau (Linux 6.12, XNU) ; Windows : appels directs signalés avec leur numéro de service (procédé de contournement des surveillances). Regroupés par appel, avec ce qui mérite l’attention (ptrace, chargement de module, exécution sans fichier, réseau…). Utile pour les binaires statiques, Go, le shellcode et les logiciels malveillants pour objets connectés.',
    input: { target: TARGET, all: t.bool('chaque site plutôt que le regroupement par appel', { def: false }), limit: t.int('lignes', { def: 300, min: 1, max: 100000 }) },
    slow: true,
    run: (a, c) => {
      const x = c.target();
      if (!x.isNative) throw new InputError(`« ${x.name} » n’est pas un binaire natif (${x.ident.desc}).`);
      const r = findSyscalls(x.program, x.analysis, c.signal), stopped = c.signal.aborted;
      if (!r.abi) return { data: 'système ou processeur sans table d’appels reconnue (BSD, Solaris, ou architecture non prise en charge)' };
      const win = r.abi.key === 'windows', label = (s: { name: string; nr: number | null }) => (s.nr === null ? '(numéro calculé)' : win ? `service 0x${s.nr.toString(16)}` : s.name || `#${s.nr}`);
      const limits: string[] = [], unresolved = r.sites.filter((s) => s.nr === null).length;
      if (unresolved) limits.push(`${unresolved} appel(s) au numéro calculé à l’exécution (non résolu statiquement)`);
      if (r.outside) limits.push(`${r.outside} motif(s) d’instruction hors du code analysé, ignorés`);
      if (stopped) limits.push('recherche interrompue : résultats partiels');
      if (!r.sites.length) return { data: { systeme: r.abi.label, appels: 'aucun appel système direct : le programme passe par ses bibliothèques' }, limits };
      const attack = new Set<string>();
      if (win) attack.add('T1106 Native API');
      for (const s of r.sites) { const q = SENSITIVE[s.name]; if (q?.attack) attack.add(q.attack); }
      let rows: any[];
      if (a.all) rows = r.sites.map((s) => ({ adresse: x.program.fmt(s.at), fonction: s.func, appel: label(s), numero: s.nr ?? '', obtenu: s.how }));
      else {
        const by = new Map<string, { nr: number | null; n: number; funcs: Set<string> }>();
        for (const s of r.sites) { const k = label(s), e = by.get(k) ?? { nr: s.nr, n: 0, funcs: new Set<string>() }; e.n++; e.funcs.add(s.func); by.set(k, e); }
        rows = [...by].sort((m, n) => n[1].n - m[1].n).map(([k, e]) => ({ appel: k, numero: e.nr ?? '', sites: e.n, fonctions: [...e.funcs].slice(0, 4).join(', ') + (e.funcs.size > 4 ? ` … (${e.funcs.size})` : ''), note: SENSITIVE[k]?.note ?? '' }));
      }
      if (rows.length > a.limit) limits.push(`${rows.length} lignes, ${a.limit} affichées (limit)`);
      const sens = [...new Set(r.sites.filter((s) => SENSITIVE[s.name]).map((s) => `${s.name} : ${SENSITIVE[s.name].note}`))];
      return {
        data: { systeme: r.abi.label, appels: r.sites.length, nommes: r.sites.filter((s) => s.name).length, ...(win ? { remarque: 'appels système directs dans un programme Windows : procédé courant pour échapper aux surveillances en mode utilisateur (EDR)' } : {}), ...(sens.length ? { a_surveiller: sens } : {}), ...(attack.size ? { techniques_attack: [...attack] } : {}), liste: rows.slice(0, a.limit) },
        limits, next: ['hooks', 'decompile', 'triage'],
      };
    },
  },
  {
    name: 'hooks', group: 'dynamic', title: 'Scripts d’observation',
    desc: 'Écrit un script prêt à lancer pour observer des fonctions pendant l’exécution, arguments et valeur de retour à chaque appel : Frida pour un binaire natif (ELF, PE, Mach-O, bibliothèque .so d’un APK) ou des méthodes Java d’un APK/DEX, GDB (Python) et LLDB pour le natif. Décalages calculés depuis la base du module, types des arguments tirés des prototypes connus (chaînes lues, entiers, pointeurs). Sans at=, suit les fonctions exportées.',
    input: { target: TARGET, at: t.strs('fonctions ou adresses (natif), classes ou méthodes com.x.Classe[.methode] (Java)'), format: t.oneOf(['frida', 'gdb', 'lldb'] as const, 'outil d’observation', { def: 'frida' }), args: t.int('arguments montrés quand le prototype est inconnu', { def: 4, min: 0, max: 8 }), out: t.str('fichier du script (sinon affiché)') },
    writes: true,
    run: (a, c) => {
      const x = c.target(), java = !x.isNative && (x.ident.type === 'apk' || x.ident.type === 'dex' || x.data.toString('latin1', 0, 4) === 'dex\n');
      let text: string, count: number, notes: string[];
      if (java) {
        if (a.format !== 'frida') throw new InputError('Les méthodes Java se suivent avec Frida : format=frida.');
        ({ text, count, notes } = fridaJava(x, a.at));
      } else {
        if (!x.isNative) throw new InputError(`« ${x.name} » n’est ni un binaire natif ni un APK/DEX (${x.ident.desc}).`);
        const r = nativeHooks(x, a.at, a.args);
        if (!r.hooks.length) throw new InputError('Aucune fonction à suivre : indiquez at=.');
        notes = r.notes; count = r.hooks.length;
        text = a.format === 'gdb' ? gdbScript(x, x.name, r.hooks) : a.format === 'lldb' ? lldbScript(x, x.name, r.hooks) : fridaNative(x.name, r.hooks);
      }
      if (a.out) {
        const o = c.session.path(a.out);
        if (existsSync(o)) throw new InputError(`« ${o} » existe déjà : choisissez un autre nom.`);
        c.session.need('write', 'l’écriture du script');
        writeNew(o, text);
        return { data: { fichier: o, format: a.format, fonctions: count, lancement: text.split('\n').find((l) => /Usage/.test(l))?.replace(/^[#/ ]+Usage : /, '') }, limits: notes, noEvidence: true };
      }
      return { text, data: { format: a.format, fonctions: count }, limits: notes };
    },
  },
];
