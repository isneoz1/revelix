// Émulation, modification, assemblage et contraintes : rien n'est exécuté sur la machine, l'original n'est jamais modifié.
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { Emulator } from '../dynamic/emulator.ts';
import { disassemble, formatAsm } from '../native/disasm.ts';
import { hexdump, parsePattern } from '../util/bin.ts';
import { peChecksum } from '../formats/pe.ts';
import { assembleX86, assembleA64, invertJump } from '../native/assemble.ts';
import { solveSmt, proveEqual } from '../native/solver.ts';
import { writeNew } from '../util/write.ts';

const big = (s: string): bigint => { try { const u = s.trim(); return u.startsWith('-') ? BigInt.asUintN(64, -BigInt(u.slice(1))) : BigInt(u); } catch { throw new InputError(`Nombre invalide : ${s}`); } };
/** Argument : nombre, adresse ou nom, str:texte, wstr:texte, hex:octets, buf:taille. */
function argument(x: Target, e: Emulator, s: string, buffers: { name: string; addr: number; size: number }[]): bigint {
  const put = (b: Uint8Array, n = b.length) => { const a = e.alloc(n + 16); e.writeBytes(a, b); buffers.push({ name: s.length > 40 ? s.slice(0, 37) + '…' : s, addr: a, size: n }); return x.program.va(a); };
  if (s.startsWith('str:')) return put(Uint8Array.from([...Buffer.from(s.slice(4), 'utf8'), 0]));
  if (s.startsWith('wstr:')) return put(Uint8Array.from([...Buffer.from(s.slice(5), 'utf16le'), 0, 0]));
  if (s.startsWith('hex:')) return put(Buffer.from(s.slice(4).replace(/\s/g, ''), 'hex'));
  if (s.startsWith('buf:')) { const n = Number(s.slice(4)); if (!(n > 0 && n <= 1 << 24)) throw new InputError('buf: taille de 1 à 16 Mo.'); return put(new Uint8Array(n)); }
  if (/^-?(0x[0-9a-f]+|\d+)$/i.test(s)) return big(s);
  if (s.startsWith('&') || s.startsWith('@')) return x.program.va(x.addr(s.slice(1)));
  return x.program.va(x.addr(s));
}

export const dynamicTools: Tool[] = [
  {
    name: 'emulate', group: 'dynamic', title: 'Émuler une fonction', core: true, desc: 'Exécute une fonction dans un émulateur isolé (tout processeur, sans lancer le binaire) : déchiffrer des chaînes, vérifier un calcul. Arguments : 42, 0x10, str:texte, wstr:texte, hex:0102, buf:64, ou un nom/adresse. Imports courants simulés (malloc, memcpy, strlen, printf…).',
    input: { target: TARGET, func: t.req('fonction ou adresse de départ', { alias: ['at', 'address'] }), args: t.strs('arguments'), regs: t.strs('registres, ex. « RAX=5 »'), mem: t.strs('mémoire à écrire, ex. « 0x404000=hex:0102 »'), until: t.str('adresse d’arrêt (au lieu du retour)'), read: t.strs('zones à relire à la fin, ex. « 0x404000:32 »'), steps: t.int('instructions au maximum', { def: 2_000_000, max: 100_000_000 }), trace: t.int('instructions tracées', { def: 0, max: 20_000 }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, e = new Emulator(p), at = x.addr(a.func), buffers: { name: string; addr: number; size: number }[] = [];
      for (const m of a.mem ?? []) { const k = m.indexOf('='); if (k < 0) throw new InputError(`mem : forme adresse=valeur attendue (${m})`); const ad = x.addr(m.slice(0, k)), v = m.slice(k + 1); const b = v.startsWith('hex:') ? Buffer.from(v.slice(4).replace(/\s/g, ''), 'hex') : v.startsWith('str:') ? Buffer.from(v.slice(4) + '\0') : null; e.map(ad, b?.length ?? 8); if (b) e.writeBytes(ad, b); else e.store(ad, p.psize, big(v)); }
      const args = (a.args ?? []).map((s: string) => argument(x, e, s, buffers));
      for (const r of a.regs ?? []) { const [n, v] = r.split('='); if (!v) throw new InputError(`regs : forme NOM=valeur attendue (${r})`); try { e.setReg(n.trim(), argument(x, e, v.trim(), buffers)); } catch (q: any) { throw new InputError(q.message); } }
      if (args.length > e.conv.ints.length && !e.conv.stackArg && !e.conv.ints.length) throw new InputError('Convention d’appel inconnue pour ce processeur : passez les valeurs par regs.');
      const until = a.until ? x.addr(a.until) : undefined, r = e.call(p.arch.cpu === 'arm' && x.analyzed && x.analysis.isThumb(at) ? at + 0 : at, args, { maxSteps: a.steps, trace: a.trace, until, signal: c.signal });
      const bits = p.psize * 8, show = (ad: number, n: number) => { const b = e.readBytes(ad, Math.min(n, 4096)), z = b.indexOf(0), txt = Buffer.from(b.subarray(0, z < 0 ? b.length : z)).toString('utf8'); return `${hexdump(b, p.va(ad))}${/^[\x09\x0a\x0d\x20-\x7e -￿]{2,}$/.test(txt) ? `\n  texte : ${JSON.stringify(txt)}` : ''}`; };
      const lines = [`arrêt : ${r.stop}`, `instructions : ${r.steps}`, `${e.conv.ret || 'retour'} = 0x${r.ret.toString(16)} (${BigInt.asIntN(bits, r.ret)})`];
      const ra = p.toOff(r.ret);
      if (ra > 0xfff) { try { const s = e.cstr(ra, 400); if (s.length > 2 && /^[\x09\x0a\x0d\x20-\x7e -￿]+$/.test(s)) lines.push(`  texte pointé par le retour : ${JSON.stringify(s)}`); } catch { /* pas un pointeur */ } }
      for (const b of buffers) lines.push(`\n${b.name} @ ${p.fmt(b.addr)} après exécution :\n${show(b.addr, b.size)}`);
      for (const z of a.read ?? []) { const [q, n] = z.split(':'); lines.push(`\n${z} :\n${show(/^0x/.test(q) || /^\d/.test(q) ? p.toOff(BigInt(q)) : x.addr(q), Number(n) || 64)}`); }
      if (r.out) lines.push(`\nsortie simulée :\n${r.out}`);
      if (r.calls.length) lines.push(`\nappels externes (${r.calls.length}) :\n${r.calls.slice(0, 120).map((s) => '  ' + s).join('\n')}`);
      if (r.trace.length) lines.push(`\ntrace :\n${r.trace.join('\n')}`);
      return { text: lines.join('\n'), limits: r.unknown.length ? [`simulé par 0 (comportement inconnu) : ${r.unknown.slice(0, 20).join(', ')}`] : [] };
    },
  },
  {
    name: 'assemble', group: 'patch', title: 'Assembler', desc: 'Traduit de l’assembleur en octets (x86, x86-64, ARM64) et vérifie le résultat en le désassemblant.',
    input: { target: TARGET, code: t.req('instructions, séparées par des retours à la ligne ou « ; »'), at: t.str('adresse (sauts relatifs)'), arch: t.oneOf(['auto', 'x64', 'x86', 'arm64'] as const, 'processeur', { def: 'auto' }) },
    run: (a, c) => {
      let cpu = a.arch as string, base = 0n;
      if (cpu === 'auto' || a.at) { const x = c.target(); if (cpu === 'auto') cpu = x.program.arch.cpu; if (a.at) base = x.program.va(x.addr(a.at)); }
      try { const r = cpu === 'arm64' ? assembleA64(a.code, base) : cpu === 'x64' || cpu === 'x86' ? assembleX86(a.code, cpu === 'x64' ? 64 : 32, base) : null; if (!r) throw new Error(`Assembleur non disponible pour ${cpu} : donnez directement les octets à patch.`); return { data: { octets: r.bytes.toString('hex'), taille: r.bytes.length, instructions: r.lines.map((l) => `${l.hex.padEnd(22)} ${l.text}`) } }; } catch (e: any) { throw new InputError(e.message); }
    },
  },
  {
    name: 'patch', group: 'patch', title: 'Modifier une copie', writes: true, desc: 'Écrit une COPIE modifiée du fichier (l’original reste intact) : octets, assembleur, nop, inversion de saut, retour constant, texte. Corrige la somme de contrôle PE et signale les signatures rompues.',
    input: { target: TARGET, out: t.req('fichier de sortie (ne doit pas exister)'), edits: t.arr(t.obj({ at: t.req('adresse, nom, file:0x… ou motif:48 8b ??'), hex: t.str('octets'), asm: t.str('assembleur'), nop: t.int('nombre d’octets à neutraliser (0 = l’instruction)'), invert: t.bool('inverser le saut conditionnel'), ret: t.str('remplacer le début de la fonction par « retourner cette valeur »'), text: t.str('texte (complété par des zéros jusqu’à la taille de l’ancien)') }, 'modification'), 'modifications', { req: true }) },
    run: (a, c) => {
      const x = c.target(), p = x.isNative ? x.program : null, data = Buffer.from(x.data), log: any[] = [];
      c.session.need('write', 'l’écriture d’une copie modifiée');
      const out = c.session.path(a.out);
      if (existsSync(out)) throw new InputError(`« ${out} » existe déjà.`);
      for (const e of a.edits) {
        let off: number, ad = -1;
        if (/^motif:/i.test(e.at)) { const q = parsePattern(e.at.slice(6)), hits: number[] = []; for (let i = 0; hits.length < 2 && i + q.bytes.length <= data.length; i++) { let k = 0; while (k < q.bytes.length && (data[i + k] & q.mask[k]) === q.bytes[k]) k++; if (k === q.bytes.length) hits.push(i); } if (hits.length !== 1) throw new InputError(hits.length ? `Le motif apparaît plusieurs fois : ${e.at}` : `Motif introuvable : ${e.at}`); off = hits[0]; if (p) ad = p.fromFileOff(off); }
        else if (!p || /^(file|off|fichier):/i.test(e.at)) { off = Number(String(e.at).replace(/^\w+:/, '')); if (p) ad = p.fromFileOff(off); }
        else { ad = x.addr(e.at); off = p.fileOff(ad); }
        if (!(off >= 0 && off < data.length)) throw new InputError(`Adresse absente du fichier : ${e.at}`);
        let b: Buffer;
        const cpu = p?.arch.cpu ?? '', insn = () => { const l = disassemble(p!, null, ad, { count: 1, thumb: p!.thumb.has(ad) })[0]; if (!l) throw new InputError(`Aucune instruction à ${e.at}`); return l; };
        try {
          if (e.hex) b = Buffer.from(e.hex.replace(/\s|0x/g, ''), 'hex');
          else if (e.asm) b = cpu === 'arm64' ? assembleA64(e.asm, p!.va(ad)).bytes : assembleX86(e.asm, cpu === 'x64' ? 64 : 32, p ? p.va(ad) : 0n).bytes;
          else if (e.nop !== undefined) { let n = e.nop || insn().bytes.length; const nopOf = cpu === 'arm64' ? '1f2003d5' : cpu === 'arm' ? (p!.thumb.has(ad) ? '00bf' : '00f020e3') : cpu === 'x64' || cpu === 'x86' || cpu === 'x16' ? '90' : /^MIPS/.test(p?.arch.lang ?? '') ? '00000000' : /^PowerPC/.test(p?.arch.lang ?? '') ? (p!.arch.le ? '00000060' : '60000000') : /^RISCV/.test(p?.arch.lang ?? '') ? '13000000' : ''; if (!nopOf) throw new Error('Instruction nulle inconnue pour ce processeur : donnez hex.'); const u = Buffer.from(nopOf, 'hex'); n = Math.ceil(n / u.length) * u.length; b = Buffer.concat(Array.from({ length: n / u.length }, () => u)); }
          else if (e.invert) b = invertJump(cpu, Buffer.from(insn().bytes));
          else if (e.ret !== undefined) { const v = big(e.ret); b = cpu === 'x64' ? assembleX86(v === 0n ? 'xor eax, eax; ret' : `mov rax, 0x${BigInt.asUintN(64, v).toString(16)}; ret`, 64, 0n).bytes : cpu === 'x86' ? assembleX86(v === 0n ? 'xor eax, eax; ret' : `mov eax, 0x${BigInt.asUintN(32, v).toString(16)}; ret`, 32, 0n).bytes : cpu === 'arm64' ? assembleA64(`mov x0, #${BigInt.asUintN(16, v)}; ret`, 0n).bytes : (() => { throw new Error('ret : x86, x86-64 et ARM64 seulement.'); })(); if (cpu === 'arm64' && (v < 0n || v > 65535n)) throw new Error('ret : valeur de 0 à 65535 sur ARM64.'); if (p?.pe && cpu === 'x86') log.push({ remarque: 'x86 32 bits : vérifiez que la fonction est cdecl (sinon la pile doit être nettoyée par « ret n »).' }); }
          else if (e.text !== undefined) { const old = data.indexOf(0, off) - off, n = Buffer.from(e.text, 'utf8'); if (n.length > Math.max(old, 0)) throw new Error(`Texte trop long : ${n.length} octets pour ${old} disponibles.`); b = Buffer.alloc(old); n.copy(b); }
          else throw new Error('Précisez hex, asm, nop, invert, ret ou text.');
        } catch (q: any) { throw new InputError(q.message); }
        if (!b.length || off + b.length > data.length) throw new InputError(`Modification vide ou hors du fichier : ${e.at}`);
        const before = data.toString('hex', off, off + Math.min(b.length, 24));
        b.copy(data, off);
        log.push({ adresse: ad >= 0 && p ? p.fmt(ad) : '', decalage: '0x' + off.toString(16), avant: before, apres: b.toString('hex', 0, 24), octets: b.length });
      }
      const notes: string[] = [];
      if (p?.pe) { if (p.pe.checksum) { const o = data.readUInt32LE(0x3c) + 88; data.writeUInt32LE(0, o); data.writeUInt32LE(peChecksum(data), o); notes.push('somme de contrôle PE recalculée'); } if (p.pe.dirs[4]?.rva) notes.push('la signature Authenticode ne sera plus valide'); }
      if (p?.macho?.codeSign) notes.push('la signature Mach-O est rompue : re-signer (codesign -f -s -) pour macOS');
      writeNew(out, data);
      return { data: { fichier: out, modifications: log, remarques: notes }, next: ['open', 'diff'] };
    },
  },
  {
    name: 'solve', group: 'dynamic', title: 'Contraintes (Z3)', desc: 'Solveur Z3 embarqué : prouve que deux expressions C sont équivalentes (MBA, prédicats opaques) ou résout un script SMT-LIB2.',
    input: { left: t.str('expression C, ex. « (x ^ y) + 2*(x & y) »'), right: t.str('seconde expression, ex. « x + y »'), bits: t.int('largeur en bits', { def: 32, min: 1, max: 128 }), signed: t.bool('comparaisons, divisions et décalages à droite signés', { def: false }), smt: t.str('script SMT-LIB2 complet'), timeout: t.int('secondes', { def: 30, max: 600 }) },
    run: async (a, c) => {
      try {
        if (a.smt) return { text: await solveSmt(a.smt, a.timeout * 1000, c.signal) };
        if (!a.left || !a.right) throw new Error('Indiquez left et right, ou smt.');
        return { data: await proveEqual(a.left, a.right, a.bits, a.signed, a.timeout * 1000, c.signal) };
      } catch (e: any) { throw new InputError(e.message); }
    },
  },
];
export { createRequire, formatAsm };
