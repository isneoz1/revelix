// Cryptographic keys present in a file or a memory dump (ransomware, forensics).
import { existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { findAes, findDer, findText, type KeyHit } from '../native/keys.ts';
import { writeNew } from '../util/write.ts';
import { plural } from '../util/cut.ts';
import { newLeft, leftNotes } from '../archive/contents.ts';
import { isBox, piecesOf } from './inside.ts';

const mask = (s: string) => (s.length <= 12 ? '•'.repeat(s.length) : `${s.slice(0, 6)}…${s.slice(-4)} (${plural(s.length / 2 | 0, 'byte')}; reveal=true to see everything)`);
function where(x: Target, off: number): string | undefined {
  if (!x.isNative) return undefined;
  try { const p = x.program, s = p.segs.find((g) => g.fileOff >= 0 && off >= g.fileOff && off < g.fileOff + g.data.length); return s ? p.fmt(s.start + off - s.fileOff) : undefined; } catch { return undefined; }
}
const pemCert = (der: Buffer) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/.{1,64}/g, '$&\n')}-----END CERTIFICATE-----\n`;

export const keyTools: Tool[] = [
  {
    name: 'find_keys', group: 'triage', title: 'Cryptographic keys',
    desc: 'Keys present in a file or a memory dump: expanded AES-128/192/256 key schedules (FIPS order or reversed words), RSA, EC and Ed25519 private keys (PKCS#1, PKCS#8, SEC1, PEM), X.509 certificates, OpenSSH and PuTTY keys, Bitcoin WIF keys; each one validated. Values masked unless reveal=true; out=folder extracts them (PEM, DER, hexadecimal).',
    input: { target: TARGET, aes: t.bool('search for AES key schedules', { def: true }), align: t.oneOf(['4', '1'] as const, 'AES search step: 4 (fast, usual alignment) or 1 (every offset)', { def: '4' }), max_mb: t.int('megabytes examined for AES (0 = the whole file)', { def: 0, min: 0, max: 1 << 20 }), reveal: t.bool('show the keys in full', { def: false }), out: t.str('folder where the found keys are extracted'), limit: t.int('results', { def: 500, min: 1, max: 100000 }) },
    slow: true,
    run: (a, c) => {
      const x = c.target(), b = x.data, hits: KeyHit[] = [];
      c.progress(0, 3, 'DER keys and certificates');
      const der = findDer(b), notes: string[] = [];
      if (der.capped) notes.push('very frequent DER pattern: at most 50,000 positions examined per pattern');
      hits.push(...der, ...findText(b));
      // Package or archive: the keys of the files inside, at their position in each file
      const left = newLeft();
      if (isBox(x)) for (const p of piecesOf(x, left, { signal: c.signal })) { c.progress(0, 3, p.path); const inD = findDer(p.data); if (inD.capped) notes.push(`${p.path}: very frequent DER pattern, at most 50,000 positions examined per pattern`); for (const h of [...inD, ...findText(p.data), ...(a.aes && p.data.length < 64 << 20 ? findAes(p.data, { align: Number(a.align), max: p.data.length, signal: c.signal, progress: () => {} }) : [])]) hits.push({ ...h, file: p.path }); }
      notes.push(...leftNotes(left));
      const lim = a.max_mb ? a.max_mb * (1 << 20) : b.length;
      if (a.aes) { c.progress(1, 3, 'AES key schedules'); hits.push(...findAes(b, { align: Number(a.align), max: lim, signal: c.signal, progress: (d, n) => c.progress(1 + d / n, 3, 'AES key schedules') })); if (lim < b.length) notes.push(`AES key schedules searched in the first ${a.max_mb} MiB out of ${Math.ceil(b.length / (1 << 20))} (max_mb=0 for the whole file)`); if (c.signal.aborted) notes.push('AES search interrupted'); }
      if (Number(a.align) === 4) notes.push('AES key schedules searched at addresses that are multiples of 4 (common case); align=1 for every position');
      hits.sort((m, n) => (m.file ?? '').localeCompare(n.file ?? '') || m.off - n.off);
      let written: string[] = [];
      if (a.out && hits.length) {
        const dir = c.session.path(a.out);
        c.session.need('write', 'the key extraction');
        mkdirSync(dir, { recursive: true });
        const put = (name: string, data: string | Buffer) => { const f = join(dir, name); if (existsSync(f)) throw new InputError(`“${f}” already exists: choose an empty folder.`); writeNew(f, data); written.push(name); };
        hits.forEach((h, i) => {
          const base = `${String(i + 1).padStart(3, '0')}_${h.file ? h.file.replace(/[^\w.-]+/g, '_').slice(-40) + '_' : ''}${h.type.normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^\w]+/g, '_').replace(/^_|_$/g, '')}_0x${h.off.toString(16)}`;
          if (h.pem) put(`${base}.pem`, h.pem);
          else if (h.der && /certificate/.test(h.type)) { put(`${base}.der`, h.der); put(`${base}.pem`, pemCert(h.der)); }
          else if (h.secret) put(`${base}.txt`, h.secret.toString(/WIF/.test(h.type) ? 'latin1' : 'hex') + '\n');
        });
      }
      const rows = hits.slice(0, a.limit).map((h) => ({
        ...(h.file ? { file: h.file } : {}), type: h.type, offset: '0x' + h.off.toString(16), ...(!h.file && where(x, h.off) ? { address: where(x, h.off) } : {}), size: h.size,
        ...h.detail,
        ...(h.secret ? { key: a.reveal ? h.secret.toString(/WIF/.test(h.type) ? 'latin1' : 'hex') : mask(h.secret.toString(/WIF/.test(h.type) ? 'latin1' : 'hex')) } : {}),
        ...(h.pem && a.reveal ? { pem: h.pem } : {}),
      }));
      const by: Record<string, number> = {};
      for (const h of hits) by[h.type] = (by[h.type] ?? 0) + 1;
      return { data: hits.length ? { total: hits.length, by_type: by, keys: rows, ...(written.length ? { extracted: `${plural(written.length, 'file')} in ${c.session.path(a.out)}` } : {}) } : 'no recognized key', limits: [...notes, ...(hits.length > a.limit ? [`${plural(hits.length, 'finding')}, ${a.limit} shown (limit)`] : [])], next: hits.some((h) => h.type.startsWith('AES')) ? ['transform ops="aes KEY …"'] : [] };
    },
    writes: true,
  },
];
