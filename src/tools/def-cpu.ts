// Devinette du processeur d'un code brut, pour ouvrir ensuite le binaire avec le bon langage SLEIGH.
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { guessCpu } from '../native/cpuguess.ts';

export const cpuTools: Tool[] = [
  {
    name: 'cpu_guess', group: 'triage', title: 'Deviner le processeur', desc: 'Code brut (micrologiciel, extrait mémoire, code sans en-tête) : processeur et boutisme les plus probables d’après les retours, prologues et appels caractéristiques de 25 architectures (ARM, Thumb, AArch64, MIPS, PowerPC, RISC-V, x86, SPARC, SuperH, 68000, AVR, MSP430, LoongArch, Xtensa, s390x…), au-delà du hasard ; langage à passer à open.',
    input: { target: TARGET, offset: t.int('début de la zone dans le fichier', { def: 0, min: 0 }), size: t.int('octets examinés (0 : jusqu’à la fin, 64 Mo au plus)', { def: 0, min: 0 }), top: t.int('candidats', { def: 5, min: 1, max: 30 }) },
    run: (a, c) => {
      const x = c.target(), end = a.size ? a.offset + a.size : x.data.length, b = x.data.subarray(a.offset, Math.min(end, a.offset + (64 << 20)));
      if (b.length < 64) throw new InputError('Zone trop courte : au moins 64 octets de code sont nécessaires.');
      const g = guessCpu(b), top = g[0], second = g[1];
      if (!top || top.par_ko < 0.05) return { data: 'Aucun code reconnaissable : données compressées ou chiffrées, ou architecture non couverte. Essayer une autre zone (offset/size) ou scan_embedded.' };
      const conf = top.par_ko >= 0.8 && (!second || top.score >= 2 * second.score) ? 'forte' : top.par_ko >= 0.2 && (!second || top.score >= 1.3 * second.score) ? 'moyenne' : 'faible';
      const rows = g.slice(0, a.top).map(({ id: _id, ...r }) => r);
      const tip = top.langage ? `open path=${x.name} lang=${top.langage} base=<adresse de chargement>` : `${top.processeur} : pas de désassembleur embarqué`;
      return { data: { zone: `0x${a.offset.toString(16)}–0x${(a.offset + b.length).toString(16)}`, confiance: conf, conseil: tip, candidats: rows }, limits: conf === 'faible' ? ['peu de motifs : zone peut-être hors du code, ou mélange de code et de données'] : [] };
    },
  },
];
