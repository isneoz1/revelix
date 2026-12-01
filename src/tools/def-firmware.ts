// Outil firmware : structures propres aux micrologiciels, reconnues seules ou choisies (vue) — table de vecteurs
// ARM M-profile ou RISC-V, partition NVS d'ESP-IDF, image Qualcomm MBN, conteneur Apple Image4, exécutable bFLT.
import { readFileSync, existsSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { armVectors, riscvVectors, espNvs, qcomMbn, img4, bflt, svdInterrupts, espImage, isEspImage, type ArmProfile } from '../formats/fwinfo.ts';
import { hex } from '../util/bin.ts';

const VIEWS = ['auto', 'vectors', 'riscv', 'nvs', 'mbn', 'img4', 'bflt', 'esp'] as const;
const num = (s: string | undefined, what: string): number | undefined => {
  if (s === undefined || s === '') return undefined;
  const v = Number(String(s).replace(/_/g, ''));
  if (!Number.isFinite(v) || v < 0) throw new InputError(`${what} : nombre attendu (décimal ou 0x…), reçu « ${s} »`);
  return v;
};
/** Base de chargement d'une table ARM : celle où le plus de gestionnaires tombent dans l'image (adresses usuelles des
 *  mémoires flash : 0, 0x08000000 STM32, 0x10000000 RP2040, 0x00400000 ATSAM…, et l'arrondi du vecteur Reset). */
function guessArmBase(b: Buffer, off: number): number {
  const words = Array.from({ length: Math.min(64, Math.floor((b.length - off) / 4)) }, (_, i) => b.readUInt32LE(off + 4 * i)).slice(1).filter((a) => a & 1);
  const reset = b.length >= off + 8 ? b.readUInt32LE(off + 4) & ~1 : 0;
  const cands = [0, 0x08000000, 0x10000000, 0x00400000, 0x00800000, 0x00080000, 0x1fff0000, 0x00010000, (reset & 0xfff00000) >>> 0, (reset & 0xffff0000) >>> 0];
  let best = 0, score = -1;
  for (const c of [...new Set(cands)]) { const s = words.filter((a) => (a & ~1) >= c && (a & ~1) < c + b.length).length; if (s > score) { score = s; best = c; } }
  return best;
}
const isNvs = (b: Buffer) => b.length >= 4096 && b.length % 4096 === 0 && [0xfffffffe, 0xfffffffc, 0xfffffff8].includes(b.readUInt32LE(0)) && (b[8] === 0xff || b[8] === 0xfe);
const isImg4 = (b: Buffer) => b[0] === 0x30 && /IMG4|IM4P|IM4M/.test(b.toString('latin1', 2, 16));

export const firmwareTools: Tool[] = [
  {
    name: 'firmware', group: 'firmware', title: 'Structures de micrologiciel',
    desc: 'Structures propres aux micrologiciels, reconnues seules : table de vecteurs ARM M-profile (pile initiale, exceptions selon le profil v6-M à v8.1-M, interruptions externes, bit Thumb, talons partagés ; noms des interruptions tirés d’un fichier CMSIS-SVD) ou RISC-V (cases de mtvec : JAL, C.J, AUIPC+JALR) ; partition NVS d’ESP-IDF (pages, CRC vérifiés, espaces de noms, entiers, chaînes, blobs v1 et v2 reconstitués, pages chiffrées signalées) ; image Qualcomm MBN v3, v5, v6, v7 (segment de hachage : empreinte de chaque segment recalculée, chaînes de certificats et champs OU) ; conteneur Apple Image4 (IM4P : type, compression, chiffrement ; IM4M : appareil, ECID, empreintes des images, certificats ; IM4R) ; exécutable uClinux bFLT ; image d’application ou d’amorce ESP32/ESP8266 (puce, segments et zones mémoire, somme et SHA-256 vérifiés, version, projet et ESP-IDF du descripteur d’application). Rien n’est exécuté ni déchiffré.',
    input: {
      target: TARGET, view: t.oneOf(VIEWS, 'structure', { def: 'auto' }),
      base: t.str('adresse de chargement de l’image (vecteurs : sinon déduite)'), offset: t.str('décalage de la table de vecteurs dans le fichier (0 par défaut)'),
      profile: t.oneOf(['auto', 'v6m', 'v7m', 'v8m-base', 'v8m-main'] as const, 'profil ARM M (noms des exceptions)', { def: 'auto' }),
      svd: t.str('fichier CMSIS-SVD : noms des interruptions'), slots: t.int('cases RISC-V lues au plus', { def: 64, min: 1, max: 4096 }),
    },
    run: (a, c) => {
      const x = c.target(), b = x.data;
      let view = a.view as (typeof VIEWS)[number];
      if (view === 'auto') view = b.toString('latin1', 0, 4) === 'bFLT' ? 'bflt' : isImg4(b) ? 'img4' : isNvs(b) ? 'nvs' : isEspImage(b) ? 'esp' : b.readUInt32BE(0) === 0x7f454c46 ? 'mbn' : 'vectors';
      const limits: string[] = [];
      try {
        switch (view) {
          case 'bflt': return { data: bflt(b), next: ['unpack', 'open'] };
          case 'esp': { const r = espImage(b); return { data: r, limits: r.anomalies, next: ['open', 'strings'] }; }
          case 'img4': return { data: img4(b), next: ['unpack', 'decode'] };
          case 'mbn': return { data: qcomMbn(b), next: ['inspect', 'functions'] };
          case 'nvs': { const r = espNvs(b); return { data: r, limits: r.anomalies, next: ['secrets', 'iocs'] }; }
          case 'riscv': case 'vectors': {
            const off = num(a.offset, 'offset') ?? 0, given = num(a.base, 'base');
            const base = given ?? (x.isNative && x.program.imageBase ? x.program.imageBase : view === 'riscv' ? 0 : guessArmBase(b, off));
            if (given === undefined) limits.push(`base de chargement ${hex(base)} ${x.isNative && x.program.imageBase ? 'prise de la cible ouverte' : 'supposée d’après les adresses des gestionnaires'} (base= pour l’imposer)`);
            if (view === 'riscv') { const r = riscvVectors(b, { base, offset: off, slots: a.slots }); return { data: r, limits: [...limits, ...r.anomalies], next: ['open', 'cpu_guess'] }; }
            let names: Map<number, string> | undefined;
            if (a.svd) { const f = c.session.path(a.svd); if (!existsSync(f)) throw new InputError(`Fichier SVD introuvable : ${f}`); names = svdInterrupts(readFileSync(f, 'utf8')); if (!names.size) limits.push('fichier SVD sans interruption déclarée'); }
            const r = armVectors(b, { base, offset: off, profile: a.profile as ArmProfile | 'auto', irqNames: names });
            return { data: r, limits: [...limits, ...r.anomalies], next: [`open lang=ARM:LE:32:Cortex base=${hex(base)}`, 'cpu_guess'] };
          }
        }
      } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(`${view} : ${e.message}`); }
      return { data: 'structure non reconnue' };
    },
  },
];
