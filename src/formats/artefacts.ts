// Artefacts système : Prefetch Windows, historique Internet Explorer, cookies Safari, journaux Apple (ASL, BSM), utmp,
// base mlocate, journal systemd, fuseaux horaires.
import { Bin, hex } from '../util/bin.ts';
import { xpressHuff } from '../archive/lz.ts';
import { lz4Block, xz, zstd } from '../archive/codecs.ts';

const L = (b: Buffer, o: number, n: number) => b.toString('latin1', o, Math.min(b.length, o + n));
const clean = (s: string) => s.replace(/\0[\s\S]*$/, '');
const iso = (ms: number) => { try { return new Date(ms).toISOString(); } catch { return String(ms); } };
const ft = (b: Buffer, o: number) => { const v = Number(b.readBigUInt64LE(o)); return v ? iso(v / 10000 - 11644473600000) : ''; };

/** Prefetch Windows (XP à 11), compressé ou non. */
export function prefetch(b: Buffer): any {
  if (L(b, 0, 3) === 'MAM') { const size = b.readUInt32LE(4); b = xpressHuff(b.subarray(8), size); }
  const v = b.readUInt32LE(0);
  if (L(b, 4, 4) !== 'SCCA') throw new Error('Prefetch attendu');
  const W: Record<number, string> = { 17: 'XP / 2003', 23: 'Vista / 7', 26: '8.1', 30: '10', 31: '11' }, exe = clean(b.toString('utf16le', 16, 76)), mo = b.readUInt32LE(84), mn = b.readUInt32LE(88), so = b.readUInt32LE(100), sl = b.readUInt32LE(104), vo = b.readUInt32LE(108), vn = b.readUInt32LE(112);
  const runs = v === 17 ? [ft(b, 120)] : v === 23 ? [ft(b, 128)] : Array.from({ length: 8 }, (_, i) => ft(b, 128 + i * 8)).filter(Boolean), count = v === 17 ? b.readUInt32LE(144) : v === 23 ? b.readUInt32LE(152) : mo === 0x130 ? b.readUInt32LE(208) : b.readUInt32LE(208) || b.readUInt32LE(200);
  const files = b.toString('utf16le', so, so + sl).split('\0').filter(Boolean), vsz = v === 17 ? 40 : v === 23 ? 104 : v === 26 ? 104 : 96;
  const vols = Array.from({ length: Math.min(vn, 64) }, (_, i) => { const o = vo + i * vsz, po = vo + b.readUInt32LE(o), pl = b.readUInt32LE(o + 4); return { chemin: b.toString('utf16le', po, po + pl * 2), cree: ft(b, o + 8), serie: b.readUInt32LE(o + 16).toString(16).toUpperCase() }; });
  return { format: `Prefetch Windows ${W[v] ?? v}`, programme: exe, empreinte: b.readUInt32LE(76).toString(16).toUpperCase(), executions: count, dernieres: runs, volumes: vols, fichiers_charges: files.length, mesures: mn, fichiers: files };
}
/** Cookies Safari (Cookies.binarycookies) : valeurs masquées. */
export function binaryCookies(b: Buffer): any {
  const n = b.readUInt32BE(4), sizes = Array.from({ length: n }, (_, i) => b.readUInt32BE(8 + i * 4)), out: any[] = [];
  let p = 8 + n * 4;
  for (const z of sizes) {
    const pg = b.subarray(p, p + z), c = pg.readUInt32LE(4);
    for (let i = 0; i < c; i++) { const o = pg.readUInt32LE(8 + i * 4), k = pg.subarray(o), f = k.readUInt32LE(8), s = (q: number) => { const a = k.readUInt32LE(q); return a ? clean(L(k, a, 4096)) : ''; }, d = (q: number) => iso(k.readDoubleLE(q) * 1000 + 978307200000), val = s(28); out.push({ domaine: s(16), nom: s(20), chemin: s(24), valeur: val ? `(${val.length} caractères)` : '', expire: d(40), cree: d(48), drapeaux: `${f & 1 ? 'Secure ' : ''}${f & 4 ? 'HttpOnly' : ''}`.trim() }); }
    p += z;
  }
  return { format: 'Cookies Safari', pages: n, cookies: out.length, remarque: 'valeurs masquées', liste: out };
}
/** Journal Apple System Log. */
export function asl(b: Buffer, max = 1000): any {
  const str = (o: number): string => { if (o < 0) return ''; if (o === 0) return ''; const hi = b.readUInt32BE(o < b.length - 4 ? o : 0); void hi; return ''; };
  void str;
  const S = (p: number): string => { const v = b.readBigUInt64BE(p); if (v === 0n) return ''; if (v >> 63n) { const n = Number((v >> 56n) & 0x7fn); return b.toString('utf8', p + 1, p + 1 + n); } const o = Number(v); if (o + 6 > b.length || b.readUInt16BE(o) !== 1) return ''; const n = b.readUInt32BE(o + 2); return clean(b.toString('utf8', o + 6, o + 6 + n)); };
  const LV = ['urgence', 'alerte', 'critique', 'erreur', 'avertissement', 'avis', 'information', 'débogage'], out: any[] = [];
  let p = Number(b.readBigUInt64BE(16)), total = 0;
  const seen = new Set<number>();
  while (p && p + 114 <= b.length && !seen.has(p)) {
    seen.add(p); total++;
    const o = p + 6, next = Number(b.readBigUInt64BE(o));
    if (out.length < max) out.push({ date: iso(Number(b.readBigUInt64BE(o + 16)) * 1000), niveau: LV[b.readUInt16BE(o + 28)] ?? b.readUInt16BE(o + 28), pid: b.readUInt32BE(o + 32), uid: b.readInt32BE(o + 36), hote: S(o + 60), expediteur: S(o + 68), service: S(o + 76), message: S(o + 84).slice(0, 500) });
    p = next;
  }
  return { format: 'Journal Apple (ASL)', version: b.readUInt32BE(12), cree: iso(Number(b.readBigUInt64BE(24)) * 1000), messages: total, liste: out };
}
/** Journal d'audit BSM (macOS, FreeBSD, Solaris). */
export function bsm(b: Buffer, max = 1000): any {
  const EV: Record<number, string> = { 0: 'indéfini', 1: 'exit', 2: 'fork', 6: 'unlink', 23: 'execve', 72: 'open', 113: 'setuid', 6152: 'login', 6153: 'logout', 6159: 'su', 6171: 'arrêt', 45000: 'démarrage audit', 45023: 'authentification', 45025: 'authentification SecSrvr', 45028: 'sudo', 45044: 'session ouverte', 45046: 'session fermée' }, out: any[] = [], cnt: Record<string, number> = {};
  let total = 0;
  for (let p = 0; p + 18 <= b.length;) {
    const t = b[p];
    if (t === 0x11) { p += 11 + b.readUInt16BE(p + 9); continue; } // en-tête de fichier
    if (t !== 0x14 && t !== 0x74 && t !== 0x15) { p++; continue; }
    const n = b.readUInt32BE(p + 1);
    if (n < 18 || p + n > b.length) break;
    const ev = b.readUInt16BE(p + 6), w = t === 0x74, ts = w ? Number(b.readBigUInt64BE(p + 10)) : b.readUInt32BE(p + 10), tx: string[] = [];
    let ret = '', subj = '';
    for (let q = p + (w ? 26 : t === 0x15 ? 18 + 4 + b.readUInt32BE(p + 10) : 18), e = p + n; q < e;) {
      const k = b[q];
      if (k === 0x28) { const l = b.readUInt16BE(q + 1); tx.push(clean(b.toString('utf8', q + 3, q + 3 + l))); q += 3 + l; }
      else if (k === 0x23) { const l = b.readUInt16BE(q + 1); tx.push(clean(b.toString('utf8', q + 3, q + 3 + l))); q += 3 + l; }
      else if (k === 0x27) { ret = `${b[q + 1]} (${b.readInt32BE(q + 2)})`; q += 6; } else if (k === 0x72) { ret = `${b[q + 1]}`; q += 10; }
      else if (k === 0x24) { subj = `uid ${b.readInt32BE(q + 5)} pid ${b.readUInt32BE(q + 21)}`; q += 37; } else if (k === 0x7a) { subj = `uid ${b.readInt32BE(q + 5)} pid ${b.readUInt32BE(q + 21)}`; q += 33 + (b.readUInt32BE(q + 33) === 16 ? 20 : 8); }
      else if (k === 0x2d) { const l = b.readUInt16BE(q + 6); tx.push(`${clean(b.toString('utf8', q + 8, q + 8 + l))}=${hex(b.readUInt32BE(q + 2))}`); q += 8 + l; }
      else if (k === 0x71) { const l = b.readUInt16BE(q + 10); tx.push(clean(b.toString('utf8', q + 12, q + 12 + l))); q += 12 + l; }
      else if (k === 0x3e) q += 33; else if (k === 0x3c || k === 0x3d) { const c = b.readUInt32BE(q + 1); q += 5; for (let i = 0; i < c && q < e; i++) { const z = b.indexOf(0, q); if (z < 0 || z >= e) break; tx.push(b.toString('utf8', q, z)); q = z + 1; } }
      else if (k === 0x13) q += 7; else break;
    }
    total++;
    const nm = EV[ev] ?? `événement ${ev}`; cnt[nm] = (cnt[nm] ?? 0) + 1;
    if (out.length < max) out.push({ date: iso(ts * 1000), evenement: nm, sujet: subj, texte: tx.join(' | ').slice(0, 300), retour: ret });
    p += n;
  }
  return { format: 'Audit BSM', enregistrements: total, par_evenement: cnt, liste: out };
}
export function mlocate(b: Buffer, max = 1000): any {
  const cs = b.readUInt32BE(8), out: any[] = []; let p = 16, e = b.indexOf(0, p);
  const root = b.toString('utf8', p, e); p = e + 1;
  const conf: string[] = L(b, p, cs).split('\0').filter(Boolean); p += cs;
  let dirs = 0, files = 0;
  while (p + 16 <= b.length) {
    const t = Number(b.readBigUInt64BE(p)); e = b.indexOf(0, p + 16); if (e < 0) break;
    const path = b.toString('utf8', p + 16, e), l: string[] = []; p = e + 1; dirs++;
    for (;;) { const k = b[p++]; if (k === undefined || k === 2) break; const z = b.indexOf(0, p); if (z < 0) { p = b.length; break; } l.push(b.toString('utf8', p, z) + (k === 1 ? '/' : '')); p = z + 1; files++; }
    if (out.length < max) out.push({ dossier: path, modifie: iso(t * 1000), contenu: l.join(' ').slice(0, 600) });
  }
  return { format: 'Base mlocate', racine: root, configuration: conf, dossiers: dirs, entrees: files, liste: out };
}
/** Historique et cache d'Internet Explorer (index.dat). */
export function msiecf(b: Buffer, max = 1000): any {
  const out: any[] = [], cnt: Record<string, number> = {};
  for (let p = 0x4000 < b.length ? 0x4000 : 0x250; p + 128 <= b.length; p += 128) {
    const k = L(b, p, 4); if (!/^(URL |LEAK|REDR)$/.test(k)) continue;
    const blocks = b.readUInt32LE(p + 4); if (blocks < 1 || blocks > 2000) continue;
    cnt[k.trim()] = (cnt[k.trim()] ?? 0) + 1;
    if (out.length >= max) continue;
    if (k === 'REDR') { out.push({ genre: 'redirection', adresse: clean(L(b, p + 16, blocks * 128 - 16)) }); continue; }
    const ver = L(b, 24, 3) === '4.7' ? 4 : 5, lo = b.readUInt32LE(p + 52), fo = b.readUInt32LE(p + 60), ho = b.readUInt32LE(p + 68), hl = b.readUInt32LE(p + 72);
    out.push({ genre: k === 'URL ' ? 'adresse' : 'fuite', adresse: lo ? clean(L(b, p + lo, 2048)) : '', fichier: fo ? clean(L(b, p + fo, 260)) : '', acces: ft(b, p + 16), modifie: ft(b, p + 8), acces_nombre: b.readUInt32LE(p + (ver === 4 ? 84 : 84)), entetes: hl && ho ? clean(L(b, p + ho, Math.min(hl, 400))).replace(/\r\n/g, ' | ') : '' });
    p += (blocks - 1) * 128;
  }
  return { format: clean(L(b, 0, 28)).trim(), taille: b.readUInt32LE(28), enregistrements: cnt, liste: out };
}
export function tzif(b: Buffer): any {
  const v = b[4] ? Number(String.fromCharCode(b[4])) : 1, c = (o: number) => [0, 4, 8, 12, 16, 20].map((k) => b.readUInt32BE(o + 20 + k)), [ig, is, lp, tm, ty, ch] = c(0);
  let o = 0, w = 4, n = { tm, ty, ch };
  if (v >= 2) { o = 44 + tm * 5 + ty * 6 + ch + lp * 8 + is + ig; const d = c(o); n = { tm: d[3], ty: d[4], ch: d[5] }; w = 8; const [ig2, is2, lp2] = d; void ig2; void is2; void lp2; }
  const p = o + 44, T = (i: number) => (w === 8 ? Number(b.readBigInt64BE(p + i * 8)) : b.readInt32BE(p + i * 4)), ix = p + n.tm * w, tt = ix + n.tm, ab = tt + n.ty * 6;
  const types = Array.from({ length: n.ty }, (_, i) => ({ decalage: b.readInt32BE(tt + i * 6), ete: b[tt + i * 6 + 4] === 1, nom: clean(L(b, ab + b[tt + i * 6 + 5], 12)) })), tail = b.toString('latin1', b.lastIndexOf(10, b.length - 2) + 1).trim();
  return { format: `Fuseau horaire TZif v${v}`, regle: v >= 2 ? tail : undefined, types: types.map((t) => `${t.nom} ${t.decalage >= 0 ? '+' : ''}${t.decalage / 3600} h${t.ete ? ' (été)' : ''}`), transitions: n.tm, dernieres: Array.from({ length: Math.min(12, n.tm) }, (_, i) => { const k = n.tm - Math.min(12, n.tm) + i, t = types[b[ix + k]]; return `${iso(T(k) * 1000)} → ${t?.nom}`; }) };
}
/** utmp / wtmp Linux (384 octets) et utmpx macOS (628 octets). */
export function utmp(b: Buffer): any {
  const K = ['vide', 'niveau', 'démarrage', 'heure nouvelle', 'heure ancienne', 'init', 'connexion', 'session', 'fin', 'comptabilité'], mac = L(b, 0, 10) === 'utmpx-1.00', out: any[] = [];
  if (mac) for (let p = 628; p + 628 <= b.length; p += 628) { const ty = b.readUInt16LE(p + 296); if (ty) out.push({ genre: ({ 1: 'niveau', 2: 'démarrage', 5: 'init', 6: 'connexion', 7: 'session', 8: 'fin', 10: 'signature', 11: 'arrêt' } as any)[ty] ?? ty, utilisateur: clean(L(b, p, 256)), terminal: clean(L(b, p + 260, 32)), pid: b.readUInt32LE(p + 292), hote: clean(L(b, p + 308, 256)), date: iso(b.readUInt32LE(p + 300) * 1000) }); }
  else for (let p = 0; p + 384 <= b.length; p += 384) { const ty = b.readUInt16LE(p); if (ty && ty < 10) out.push({ genre: K[ty], pid: b.readUInt32LE(p + 4), terminal: clean(L(b, p + 8, 32)), utilisateur: clean(L(b, p + 44, 32)), hote: clean(L(b, p + 76, 256)), date: iso(b.readUInt32LE(p + 340) * 1000), adresse: b.readUInt32LE(p + 348) ? [...b.subarray(p + 348, p + 352)].join('.') : '' }); }
  return { format: mac ? 'utmpx macOS' : 'utmp / wtmp Linux', enregistrements: out.length, liste: out };
}
/** Journal binaire systemd. */
export function systemdJournal(b: Buffer, max = 1000): any {
  const r = new Bin(b), hs = r.n64(88), tail = Math.min(b.length, hs + r.n64(96)), inc = b.readUInt32LE(12), compact = !!(inc & 16), data = new Map<number, string>(), out: any[] = [];
  let entries = 0, objs = 0;
  const payload = (p: number): string => { let s = data.get(p); if (s !== undefined) return s; const fl = b[p + 1], n = r.n64(p + 8), d = b.subarray(p + (compact ? 72 : 64), p + n); try { const x = fl & 1 ? xz(d) : fl & 2 ? lz4Block(d.subarray(8), Number(d.readBigUInt64LE(0))) : fl & 4 ? zstd(d) : d; s = x.toString('utf8', 0, Math.min(x.length, 4000)); } catch { s = '(illisible)'; } data.set(p, s); return s; };
  for (let p = hs; p + 16 <= tail;) {
    const t = b[p], n = r.n64(p + 8);
    if (!t || n < 16 || p + n > b.length) break;
    objs++;
    if (t === 3) { entries++; if (out.length < max) { const f: any = {}; for (let q = p + 64; q + (compact ? 4 : 16) <= p + n; q += compact ? 4 : 16) { const o = compact ? b.readUInt32LE(q) : r.n64(q); if (o < hs || o + 64 > b.length) continue; const s = payload(o), i = s.indexOf('='); if (i > 0) f[s.slice(0, i)] = s.slice(i + 1); } out.push({ date: iso(r.n64(p + 24) / 1000), priorite: f.PRIORITY ?? '', unite: f._SYSTEMD_UNIT ?? f.UNIT ?? '', source: f.SYSLOG_IDENTIFIER ?? f._COMM ?? '', pid: f._PID ?? f.SYSLOG_PID ?? '', message: String(f.MESSAGE ?? '').slice(0, 500) }); } }
    p += (n + 7) & ~7;
  }
  return { format: 'Journal systemd', machine: b.toString('hex', 40, 56), etat: ['hors ligne', 'en ligne', 'archivé'][b[16]] ?? b[16], objets: objs, entrees: entries, liste: out };
}
