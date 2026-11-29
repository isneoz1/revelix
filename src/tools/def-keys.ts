// Clés cryptographiques présentes dans un fichier ou un vidage mémoire (rançongiciels, criminalistique).
import { existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { findAes, findDer, findText, type KeyHit } from '../native/keys.ts';
import { writeNew } from '../util/write.ts';

const mask = (s: string) => (s.length <= 12 ? '•'.repeat(s.length) : `${s.slice(0, 6)}…${s.slice(-4)} (${s.length / 2 | 0} octets ; reveal=true pour tout voir)`);
function where(x: Target, off: number): string | undefined {
  if (!x.isNative) return undefined;
  try { const p = x.program, s = p.segs.find((g) => g.fileOff >= 0 && off >= g.fileOff && off < g.fileOff + g.data.length); return s ? p.fmt(s.start + off - s.fileOff) : undefined; } catch { return undefined; }
}
const pemCert = (der: Buffer) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/.{1,64}/g, '$&\n')}-----END CERTIFICATE-----\n`;

export const keyTools: Tool[] = [
  {
    name: 'find_keys', group: 'triage', title: 'Clés cryptographiques',
    desc: 'Clés présentes dans un fichier ou un vidage mémoire : tables de clés AES-128/192/256 déroulées (ordre FIPS ou mots inversés), clés privées RSA, EC et Ed25519 (PKCS#1, PKCS#8, SEC1, PEM), certificats X.509, clés OpenSSH et PuTTY, clés Bitcoin WIF ; chacune validée. Valeurs masquées sauf reveal=true ; out=dossier les extrait (PEM, DER, hexadécimal).',
    input: { target: TARGET, aes: t.bool('chercher les tables de clés AES', { def: true }), align: t.oneOf(['4', '1'] as const, 'pas de recherche AES : 4 (rapide, alignement usuel) ou 1 (tout décalage)', { def: '4' }), max_mb: t.int('mégaoctets examinés pour AES (0 = tout le fichier)', { def: 0, min: 0, max: 1 << 20 }), reveal: t.bool('montrer les clés en entier', { def: false }), out: t.str('dossier où extraire les clés trouvées'), limit: t.int('résultats', { def: 500, min: 1, max: 100000 }) },
    slow: true,
    run: (a, c) => {
      const x = c.target(), b = x.data, hits: KeyHit[] = [];
      c.progress(0, 3, 'clés DER et certificats');
      const der = findDer(b), notes: string[] = [];
      if (der.capped) notes.push('motif DER très fréquent : 50 000 positions examinées au plus par motif');
      hits.push(...der, ...findText(b));
      const lim = a.max_mb ? a.max_mb * (1 << 20) : b.length;
      if (a.aes) { c.progress(1, 3, 'tables de clés AES'); hits.push(...findAes(b, { align: Number(a.align), max: lim, signal: c.signal, progress: (d, n) => c.progress(1 + d / n, 3, 'tables de clés AES') })); if (lim < b.length) notes.push(`tables AES cherchées dans les ${a.max_mb} premiers Mio sur ${Math.ceil(b.length / (1 << 20))} (max_mb=0 pour tout le fichier)`); if (c.signal.aborted) notes.push('recherche AES interrompue'); }
      if (Number(a.align) === 4) notes.push('tables AES cherchées aux adresses multiples de 4 (usage courant) ; align=1 pour toutes les positions');
      hits.sort((m, n) => m.off - n.off);
      let written: string[] = [];
      if (a.out && hits.length) {
        const dir = c.session.path(a.out);
        c.session.need('write', 'l’extraction des clés');
        mkdirSync(dir, { recursive: true });
        const put = (name: string, data: string | Buffer) => { const f = join(dir, name); if (existsSync(f)) throw new InputError(`« ${f} » existe déjà : choisissez un dossier vide.`); writeNew(f, data); written.push(name); };
        hits.forEach((h, i) => {
          const base = `${String(i + 1).padStart(3, '0')}_${h.type.normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^\w]+/g, '_').replace(/^_|_$/g, '')}_0x${h.off.toString(16)}`;
          if (h.pem) put(`${base}.pem`, h.pem);
          else if (h.der && /certificat/.test(h.type)) { put(`${base}.der`, h.der); put(`${base}.pem`, pemCert(h.der)); }
          else if (h.secret) put(`${base}.txt`, h.secret.toString(/WIF/.test(h.type) ? 'latin1' : 'hex') + '\n');
        });
      }
      const rows = hits.slice(0, a.limit).map((h) => ({
        type: h.type, decalage: '0x' + h.off.toString(16), ...(where(x, h.off) ? { adresse: where(x, h.off) } : {}), taille: h.size,
        ...h.detail,
        ...(h.secret ? { cle: a.reveal ? h.secret.toString(/WIF/.test(h.type) ? 'latin1' : 'hex') : mask(h.secret.toString(/WIF/.test(h.type) ? 'latin1' : 'hex')) } : {}),
        ...(h.pem && a.reveal ? { pem: h.pem } : {}),
      }));
      const by: Record<string, number> = {};
      for (const h of hits) by[h.type] = (by[h.type] ?? 0) + 1;
      return { data: hits.length ? { total: hits.length, par_type: by, cles: rows, ...(written.length ? { extraites: `${written.length} fichier(s) dans ${c.session.path(a.out)}` } : {}) } : 'aucune clé reconnue', limits: [...notes, ...(hits.length > a.limit ? [`${hits.length} trouvailles, ${a.limit} affichées (limit)`] : [])], next: hits.some((h) => h.type.startsWith('AES')) ? ['transform ops=« aes CLÉ … »'] : [] };
    },
    writes: true,
  },
];
