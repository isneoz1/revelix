// Formats Windows : raccourcis LNK, ruches de registre, journaux EVTX, minidumps, journal USN, Prefetch, corbeille.
const ft = (b: Buffer, o: number): string => { const v = b.readBigUInt64LE(o); if (!v) return ''; const d = new Date(Number(v / 10000n) - 11644473600000); return Number.isNaN(+d) ? '' : d.toISOString(); };
const guid = (b: Buffer, o: number) => { const h = b.toString('hex', o, o + 16); return `${h.slice(6, 8)}${h.slice(4, 6)}${h.slice(2, 4)}${h.slice(0, 2)}-${h.slice(10, 12)}${h.slice(8, 10)}-${h.slice(14, 16)}${h.slice(12, 14)}-${h.slice(16, 20)}-${h.slice(20)}`.toUpperCase(); };
const z16 = (b: Buffer, o: number, max = 4096) => { let e = o; while (e + 1 < b.length && e - o < max * 2 && (b[e] || b[e + 1])) e += 2; return b.toString('utf16le', o, e); };
const z8 = (b: Buffer, o: number) => { const e = b.indexOf(0, o); return b.toString('latin1', o, e < 0 ? b.length : e); };

export function parseLnk(b: Buffer): any {
  if (b.readUInt32LE(0) !== 0x4c) throw new Error('Raccourci Windows attendu');
  const fl = b.readUInt32LE(20), out: any = { creation: ft(b, 28), acces: ft(b, 36), modification: ft(b, 44), taille_cible: b.readUInt32LE(52), attributs: '0x' + b.readUInt32LE(24).toString(16), fenetre: ({ 1: 'normale', 3: 'agrandie', 7: 'réduite' } as any)[b.readUInt32LE(60)] };
  let p = 76;
  if (fl & 1) { const n = b.readUInt16LE(p), items: string[] = []; for (let q = p + 2; q < p + 2 + n;) { const s = b.readUInt16LE(q); if (!s) break; const t = b[q + 2], it = b.subarray(q, q + s); if (t === 0x1f) items.push(`{${guid(it, 4)}}`); else if ((t & 0x70) === 0x20) items.push(z8(it, 3)); else if ((t & 0x70) === 0x30) { const ext = it.indexOf(Buffer.from([0x04, 0x00, 0xef, 0xbe])); let nm = z8(it, 14); if (ext > 0) { for (let k = ext + 18; k + 4 < it.length; k += 2) { const w = z16(it, k); if (w.length >= nm.replace(/~.*$/, '').length && w.length > 2 && /^[\w .()\-&,+@!$%éèàùçâêîôûœ]+$/i.test(w)) { nm = w; break; } } } items.push(nm); } else items.push(`[0x${t.toString(16)}]`); q += s; } out.identifiants = items; p += 2 + n; }
  if (fl & 2) { const n = b.readUInt32LE(p), li = b.subarray(p, p + n), lf = li.readUInt32LE(8); if (lf & 1) { const vo = li.readUInt32LE(12); out.volume = { type: ['inconnu', 'sans racine', 'amovible', 'fixe', 'réseau', 'CD', 'RAM'][li.readUInt32LE(vo + 4)], serie: li.readUInt32LE(vo + 8).toString(16).toUpperCase(), nom: z8(li, vo + li.readUInt32LE(vo + 12)) }; out.chemin = z8(li, li.readUInt32LE(16)) + z8(li, li.readUInt32LE(24)); } if (lf & 2) { const no = li.readUInt32LE(20); out.reseau = z8(li, no + li.readUInt32LE(no + 8)); } p += n; }
  const str = (): string => { const n = b.readUInt16LE(p); p += 2; const s = fl & 0x80 ? b.toString('utf16le', p, p + n * 2) : b.toString('latin1', p, p + n); p += fl & 0x80 ? n * 2 : n; return s; };
  if (fl & 4) out.description = str(); if (fl & 8) out.chemin_relatif = str(); if (fl & 16) out.dossier_de_travail = str(); if (fl & 32) out.arguments = str(); if (fl & 64) out.icone = str();
  out.blocs = [];
  while (p + 8 <= b.length) { const n = b.readUInt32LE(p); if (n < 4) break; const sig = b.readUInt32LE(p + 4), d = b.subarray(p, p + n); if (sig === 0xa0000003) out.suivi = { machine: z8(d, 16), volume: guid(d, 32), fichier: guid(d, 48) }; else if (sig === 0xa0000001) out.variables = z16(d, 268); else out.blocs.push('0x' + sig.toString(16)); p += n; }
  if (p + 4 < b.length) out.donnees_apres_la_fin = b.length - p - 4;
  return out;
}

// ---------- Registre ----------
export interface RegKey { name: string; path: string; mtime: string; off: number; subs: number; values: number }
export class Hive {
  readonly b: Buffer; root: number; name: string;
  /** Ce que le parcours a dû laisser (ruche abîmée ou hostile) : clés déjà vues (boucle), branches au-delà de la
   *  profondeur 512, listes de sous-clés imbriquées sur plus de 8 niveaux. */
  readonly skipped = { loops: 0, deep: 0, nested: 0 };
  constructor(b: Buffer) { this.b = b; if (b.toString('latin1', 0, 4) !== 'regf') throw new Error('Ruche de registre attendue'); this.root = b.readUInt32LE(36); this.name = z16(b, 48, 32); }
  #c(o: number) { return 4096 + o; }
  key(o: number, path = ''): RegKey & { subOff: number; valOff: number } { const p = this.#c(o) + 4, b = this.b, fl = b.readUInt16LE(p + 2), n = b.readUInt16LE(p + 72), nm = fl & 0x20 ? b.toString('latin1', p + 76, p + 76 + n) : b.toString('utf16le', p + 76, p + 76 + n); return { name: nm, path: path ? `${path}\\${nm}` : nm, mtime: ft(b, p + 4), off: o, subs: b.readUInt32LE(p + 20), values: b.readUInt32LE(p + 36), subOff: b.readUInt32LE(p + 28), valOff: b.readUInt32LE(p + 40) }; }
  #list(o: number, d = 0): number[] { if (o === 0xffffffff) return []; if (d > 8) { this.skipped.nested++; return []; } const p = this.#c(o) + 4, b = this.b, t = b.toString('latin1', p, p + 2), n = b.readUInt16LE(p + 2), out: number[] = []; for (let i = 0; i < n; i++) { if (t === 'lf' || t === 'lh') out.push(b.readUInt32LE(p + 4 + i * 8)); else if (t === 'li') out.push(b.readUInt32LE(p + 4 + i * 4)); else if (t === 'ri') out.push(...this.#list(b.readUInt32LE(p + 4 + i * 4), d + 1)); } return out; }
  children(k: RegKey & { subOff: number }) { return this.#list(k.subOff).map((o) => this.key(o, k.path)); }
  valuesOf(k: RegKey & { valOff: number }): { name: string; type: string; data: any }[] {
    const out: { name: string; type: string; data: any }[] = [], b = this.b;
    if (k.valOff === 0xffffffff) return out;
    const T: Record<number, string> = { 0: 'REG_NONE', 1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD', 5: 'REG_DWORD_BE', 6: 'REG_LINK', 7: 'REG_MULTI_SZ', 11: 'REG_QWORD' };
    for (let i = 0; i < k.values; i++) { const p = this.#c(b.readUInt32LE(this.#c(k.valOff) + 4 + i * 4)) + 4, nl = b.readUInt16LE(p + 2), ds = b.readUInt32LE(p + 4), doff = b.readUInt32LE(p + 8), ty = b.readUInt32LE(p + 12), fl = b.readUInt16LE(p + 16); const name = nl ? (fl & 1 ? b.toString('latin1', p + 20, p + 20 + nl) : b.toString('utf16le', p + 20, p + 20 + nl)) : '(défaut)'; const size = ds & 0x7fffffff; let d: Buffer; if (ds & 0x80000000) d = b.subarray(p + 8, p + 8 + Math.min(4, size)); else { const q = this.#c(doff) + 4; if (size > 16344 && b.toString('latin1', q, q + 2) === 'db') { const n = b.readUInt16LE(q + 2), lo = this.#c(b.readUInt32LE(q + 4)) + 4, parts: Buffer[] = []; for (let z = 0; z < n; z++) { const bo = this.#c(b.readUInt32LE(lo + z * 4)) + 4; parts.push(b.subarray(bo, bo + 16344)); } d = Buffer.concat(parts).subarray(0, size); } else d = b.subarray(q, q + size); } let v: any = d; if (ty === 1 || ty === 2 || ty === 6) v = d.toString('utf16le').replace(/\0+$/, ''); else if (ty === 7) v = d.toString('utf16le').split('\0').filter(Boolean); else if (ty === 4 && d.length >= 4) v = d.readUInt32LE(0); else if (ty === 11 && d.length >= 8) v = d.readBigUInt64LE(0); out.push({ name, type: T[ty] ?? `type ${ty}`, data: v }); }
    return out;
  }
  open(path: string) { let k = this.key(this.root); k = { ...k, path: '' }; for (const s of path.split(/[\\/]/).filter(Boolean)) { const c = this.children(k).find((x) => x.name.toLowerCase() === s.toLowerCase()); if (!c) throw new Error(`Clé introuvable : ${s}`); k = c; } return k; }
  /** Toutes les clés, une seule fois chacune : une clé déjà vue (boucle) n'est pas reparcourue, et c'est compté. */
  *walk(k = this.open(''), d = 0, seen = new Set<number>()): Generator<RegKey & { subOff: number; valOff: number }> {
    if (seen.has(k.off)) { this.skipped.loops++; return; }
    seen.add(k.off);
    yield k;
    if (d >= 512) { if (k.subs) this.skipped.deep++; return; }
    for (const c of this.children(k)) yield* this.walk(c, d + 1, seen);
  }
  /** Ce que le parcours a laissé, en phrases. */
  gaps(): string[] {
    const s = this.skipped, r: string[] = [];
    if (s.loops) r.push(`${s.loops} clé(s) déjà parcourue(s) rencontrée(s) de nouveau (boucle dans la ruche) : non reparcourue(s)`);
    if (s.deep) r.push(`${s.deep} branche(s) au-delà de 512 niveaux de clés non parcourue(s)`);
    if (s.nested) r.push(`${s.nested} liste(s) de sous-clés imbriquée(s) sur plus de 8 niveaux non lue(s)`);
    return r;
  }
}

// ---------- EVTX ----------
export interface Evt { id: string; time: string; event: number | string; provider: string; level: string; channel: string; computer: string; xml: string }
/** Bilan de lecture d'un EVTX : blocs lus, vides ou endommagés, octets hors bloc complet, enregistrements lus, illisibles
 *  (BinXML) ou annoncés par l'en-tête de bloc mais non atteints ; « pos » : décalage atteint dans le fichier (progression). */
export interface EvtxStats { chunks: number; emptyChunks: number; badChunks: number; tail: number; records: number; unreadable: number; missing: number; pos?: number }
export const evtxStats = (): EvtxStats => ({ chunks: 0, emptyChunks: 0, badChunks: 0, tail: 0, records: 0, unreadable: 0, missing: 0 });
/** Ce que la lecture d'un EVTX n'a pas pu donner : [libellé, nombre] (rien d'ignoré en silence). */
export function evtxGaps(st: EvtxStats): [string, number][] {
  const r: [string, number][] = [];
  if (st.unreadable) r.push(['enregistrements EVTX illisibles (BinXML)', st.unreadable]);
  if (st.missing) r.push(['enregistrements EVTX annoncés par l’en-tête de bloc mais non atteints (bloc endommagé)', st.missing]);
  if (st.badChunks) r.push(['blocs EVTX de 64 Kio sans signature (endommagés)', st.badChunks]);
  if (st.tail) r.push(['octets en fin de fichier hors bloc complet', st.tail]);
  return r;
}
export function* parseEvtx(b: Buffer, st?: EvtxStats): Generator<Evt> {
  if (b.toString('latin1', 0, 7) !== 'ElfFile') throw new Error('Journal EVTX attendu');
  if (st) st.tail = b.length > 4096 ? (b.length - 4096) % 65536 : 0;
  for (let c = 4096; c + 65536 <= b.length; c += 65536) {
    if (b.toString('latin1', c, c + 7) !== 'ElfChnk') {
      if (st) { let zero = true; for (let k = c; k < c + 65536; k += 4) if (b.readUInt32LE(k)) { zero = false; break; } if (zero) st.emptyChunks++; else st.badChunks++; }
      continue;
    }
    const chunk = b.subarray(c, c + 65536);
    let got = 0;
    if (st) st.chunks++;
    for (let p = 512; p + 24 < 65536;) {
      if (chunk.readUInt32LE(p) !== 0x2a2a) break;
      const n = chunk.readUInt32LE(p + 4), id = chunk.readBigUInt64LE(p + 8).toString(), t = ft(chunk, p + 16);
      if (n < 28) break;
      let xml = '';
      try { xml = new BinXml(chunk).parse(p + 24, p + n - 4); } catch (e: any) { xml = `<!-- ${e.message} -->`; }
      const g = (re: RegExp) => xml.match(re)?.[1] ?? '';
      got++;
      if (st) { st.records++; st.pos = c + p + n; if (xml.startsWith('<!--')) st.unreadable++; }
      yield { id, time: t, event: Number(g(/<EventID[^>]*>(\d+)/)) || g(/<EventID[^>]*>([^<]*)/), provider: g(/Provider Name="([^"]*)"/), level: ({ 0: 'info', 1: 'critique', 2: 'erreur', 3: 'avertissement', 4: 'info', 5: 'détail' } as any)[g(/<Level>(\d)/)] ?? '', channel: g(/<Channel>([^<]*)/), computer: g(/<Computer>([^<]*)/), xml };
      p += n;
    }
    // En-tête de bloc : premier et dernier identifiants d'enregistrement ; un écart dit les enregistrements non atteints
    if (st) { const first = chunk.readBigUInt64LE(24), last = chunk.readBigUInt64LE(32), want = last >= first ? Number(last - first + 1n) : 0; if (want > got && want <= 4096) st.missing += want - got; }
  }
}
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
class BinXml {
  c: Buffer;
  constructor(c: Buffer) { this.c = c; }
  #name(o: number): string { return this.c.toString('utf16le', o + 8, o + 8 + this.c.readUInt16LE(o + 6) * 2); }
  parse(p: number, end: number): string { const st = { p }; return this.#frag(st, end, null); }
  #frag(s: { p: number }, end: number, subs: string[] | null): string {
    let out = '';
    const c = this.c;
    while (s.p < end) {
      const t = c[s.p];
      if (t === 0) { s.p++; break; }
      if (t === 0x0f) { s.p += 4; continue; }
      if (t === 0x0c) { out += this.#template(s); continue; }
      if (t === 0x01 || t === 0x41) { out += this.#elem(s, end, subs); continue; }
      const v = this.#content(s, subs);
      if (v === null) break;
      out += v;
    }
    return out;
  }
  #content(s: { p: number }, subs: string[] | null): string | null {
    const c = this.c, t = c[s.p];
    switch (t & 0xbf) {
      case 0x05: { const ty = c[s.p + 1]; if (ty === 1) { const n = c.readUInt16LE(s.p + 2), v = c.toString('utf16le', s.p + 4, s.p + 4 + n * 2); s.p += 4 + n * 2; return esc(v); } s.p += 2; return ''; }
      case 0x0d: case 0x0e: { const i = c.readUInt16LE(s.p + 1); s.p += 4; return subs ? subs[i] ?? '' : `%${i}`; }
      case 0x08: { const v = `&#${c.readUInt16LE(s.p + 1)};`; s.p += 3; return v; }
      case 0x09: { const o = c.readUInt32LE(s.p + 1), n = this.#name(o); if (o === s.p + 5) s.p += 5 + 10 + c.readUInt16LE(o + 6) * 2; else s.p += 5; return `&${n};`; }
      case 0x07: { const n = c.readUInt16LE(s.p + 1), v = c.toString('utf16le', s.p + 3, s.p + 3 + n * 2); s.p += 3 + n * 2; return `<![CDATA[${v}]]>`; }
    }
    return null;
  }
  #elem(s: { p: number }, end: number, subs: string[] | null): string {
    const c = this.c, has = c[s.p] & 0x40;
    const start = s.p;
    s.p += 3; // jeton + dépendance
    const size = c.readUInt32LE(s.p); s.p += 4;
    const no = c.readUInt32LE(s.p); s.p += 4;
    const nm = this.#name(no);
    if (no === s.p) s.p += 10 + c.readUInt16LE(no + 6) * 2;
    void size; void start;
    let attrs = '';
    if (has) { const al = c.readUInt32LE(s.p); s.p += 4; const ae = s.p + al; while (s.p < ae && (c[s.p] & 0xbf) === 6) { s.p++; const ao = c.readUInt32LE(s.p); s.p += 4; const an = this.#name(ao); if (ao === s.p) s.p += 10 + c.readUInt16LE(ao + 6) * 2; let v = ''; for (;;) { const t = c[s.p] & 0xbf; if (t !== 5 && t !== 0x0d && t !== 0x0e && t !== 8 && t !== 9) break; const q = this.#content(s, subs); if (q === null) break; v += q; } if (v !== '') attrs += ` ${an}="${v}"`; } s.p = Math.max(s.p, ae); }
    if (c[s.p] === 0x03) { s.p++; return `<${nm}${attrs}/>`; }
    if (c[s.p] === 0x02) s.p++;
    let body = '';
    while (s.p < end) { const t = c[s.p]; if (t === 0x04) { s.p++; break; } if (t === 0x01 || t === 0x41) { body += this.#elem(s, end, subs); continue; } if (t === 0x0c) { body += this.#template(s); continue; } const v = this.#content(s, subs); if (v === null) break; body += v; }
    return `<${nm}${attrs}>${body}</${nm}>`;
  }
  #template(s: { p: number }): string {
    const c = this.c;
    s.p += 2;
    s.p += 4; // identifiant
    const def = c.readUInt32LE(s.p); s.p += 4;
    let ds = def + 24;
    const dl = c.readUInt32LE(def + 20);
    if (def === s.p) s.p += 24 + dl;
    const n = c.readUInt32LE(s.p); s.p += 4;
    const desc: { size: number; type: number }[] = [];
    for (let i = 0; i < n && i < 10000; i++) { desc.push({ size: c.readUInt16LE(s.p), type: c[s.p + 2] }); s.p += 4; }
    const subs = desc.map((d) => { const o = s.p; s.p += d.size; return this.#value(d.type, o, d.size); });
    const st = { p: ds };
    return this.#frag(st, ds + dl, subs);
  }
  #value(t: number, o: number, n: number): string {
    const c = this.c;
    if (!n) return '';
    if (t & 0x80) { const it = t & 0x7f; if (it === 1) return c.toString('utf16le', o, o + n).split('\0').filter(Boolean).map(esc).join(', '); return c.toString('hex', o, o + n); }
    switch (t) { case 0: return ''; case 1: return esc(c.toString('utf16le', o, o + n).replace(/\0+$/, '')); case 2: return esc(c.toString('latin1', o, o + n)); case 3: return String(c.readInt8(o)); case 4: return String(c[o]); case 5: return String(c.readInt16LE(o)); case 6: return String(c.readUInt16LE(o)); case 7: return String(c.readInt32LE(o)); case 8: return String(c.readUInt32LE(o)); case 9: return c.readBigInt64LE(o).toString(); case 10: return c.readBigUInt64LE(o).toString(); case 11: return String(c.readFloatLE(o)); case 12: return String(c.readDoubleLE(o)); case 13: return c.readUInt32LE(o) ? 'true' : 'false'; case 14: return c.toString('hex', o, o + n); case 15: return `{${guid(c, o)}}`; case 16: return n === 8 ? '0x' + c.readBigUInt64LE(o).toString(16) : '0x' + c.readUInt32LE(o).toString(16); case 17: return ft(c, o); case 18: { const y = c.readUInt16LE(o), p2 = (x: number) => String(c.readUInt16LE(o + x)).padStart(2, '0'); return `${y}-${p2(2)}-${p2(6)}T${p2(8)}:${p2(10)}:${p2(12)}`; } case 19: { const k = c[o + 1]; let sid = `S-${c[o]}-${c.readUIntBE(o + 2, 6)}`; for (let i = 0; i < k; i++) sid += '-' + c.readUInt32LE(o + 8 + i * 4); return sid; } case 20: return '0x' + c.readUInt32LE(o).toString(16); case 21: return '0x' + c.readBigUInt64LE(o).toString(16); case 33: return new BinXml(c).parse(o, o + n); }
    return c.toString('hex', o, o + Math.min(n, 64));
  }
}

// ---------- Minidump ----------
export function parseMinidump(b: Buffer): any {
  if (b.toString('latin1', 0, 4) !== 'MDMP') throw new Error('Minidump attendu');
  const n = b.readUInt32LE(8), dir = b.readUInt32LE(12), out: any = { date: new Date(b.readUInt32LE(20) * 1000).toISOString(), flux: n };
  const S = (o: number) => b.toString('utf16le', o + 4, o + 4 + b.readUInt32LE(o));
  const hx = (o: number) => '0x' + b.readBigUInt64LE(o).toString(16);
  for (let i = 0; i < n; i++) {
    const t = b.readUInt32LE(dir + i * 12), o = b.readUInt32LE(dir + i * 12 + 8);
    try {
      if (t === 7) out.systeme = { architecture: ({ 0: 'x86', 5: 'ARM', 9: 'x64', 12: 'ARM64' } as any)[b.readUInt16LE(o)], processeurs: b[o + 6], windows: `${b.readUInt32LE(o + 8)}.${b.readUInt32LE(o + 12)}.${b.readUInt32LE(o + 16)}` };
      else if (t === 4) out.modules = Array.from({ length: b.readUInt32LE(o) }, (_, k) => { const p = o + 4 + k * 108; return { base: hx(p), taille: b.readUInt32LE(p + 8), nom: S(b.readUInt32LE(p + 20)), date: new Date(b.readUInt32LE(p + 16) * 1000).toISOString() }; });
      else if (t === 3) out.fils = Array.from({ length: b.readUInt32LE(o) }, (_, k) => { const p = o + 4 + k * 48; return { id: b.readUInt32LE(p), suspendu: b.readUInt32LE(p + 4), teb: hx(p + 16), pile: hx(p + 24), contexte: b.readUInt32LE(p + 44) }; });
      else if (t === 6) { const code = b.readUInt32LE(o + 8); out.exception = { fil: b.readUInt32LE(o), code: '0x' + code.toString(16), nom: ({ 0xc0000005: 'violation d’accès', 0xc00000fd: 'débordement de pile', 0x80000003: 'point d’arrêt', 0xc0000094: 'division par zéro', 0xe06d7363: 'exception C++', 0xe0434352: 'exception .NET', 0xc0000409: 'tampon de pile corrompu / fail-fast', 0xc0000374: 'tas corrompu', 0xc000001d: 'instruction illégale' } as any)[code], adresse: hx(o + 24), parametres: Array.from({ length: Math.min(15, b.readUInt32LE(o + 32)) }, (_, k) => hx(o + 40 + k * 8)) }; out._ctx = { off: b.readUInt32LE(o + 164), size: b.readUInt32LE(o + 160) }; }
      else if (t === 15) out.processus = { id: b.readUInt32LE(o + 8), demarre: new Date(b.readUInt32LE(o + 12) * 1000).toISOString() };
      else if (t === 10) out.commentaire = b.toString('latin1', o, o + 200).replace(/\0.*$/s, '');
      else if (t === 11) out.commentaire = z16(b, o);
      else if (t === 9) out.memoire = { regions: b.readUInt32LE(o), complet: true };
      else if (t === 5) out.memoire = { regions: b.readUInt32LE(o) };
      else if (t === 14) out.modules_decharges = b.readUInt32LE(o + 8);
    } catch { /* flux illisible */ }
  }
  if (out._ctx && out.systeme?.architecture === 'x64') { const c = out._ctx.off; const R = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rip']; out.registres = Object.fromEntries(R.map((r, i) => [r, hx(c + 0x78 + i * 8)])); }
  if (out.exception && out.modules) { const a = BigInt(out.exception.adresse), m = out.modules.find((x: any) => a >= BigInt(x.base) && a < BigInt(x.base) + BigInt(x.taille)); if (m) out.exception.module = `${m.nom.split('\\').pop()}+0x${(a - BigInt(m.base)).toString(16)}`; }
  delete out._ctx;
  return out;
}
/** Journal USN ($UsnJrnl:$J). */
export function parseUsn(b: Buffer, max = 100_000): any[] {
  const R: [number, string][] = [[1, 'données écrasées'], [2, 'données ajoutées'], [4, 'données tronquées'], [0x100, 'créé'], [0x200, 'supprimé'], [0x400, 'attributs étendus'], [0x800, 'sécurité'], [0x1000, 'renommé (ancien nom)'], [0x2000, 'renommé (nouveau nom)'], [0x4000, 'indexation'], [0x8000, 'attributs'], [0x10000, 'lien'], [0x20000, 'compression'], [0x40000, 'chiffrement'], [0x80000, 'identifiant d’objet'], [0x100000, 'point d’analyse'], [0x200000, 'flux'], [0x80000000, 'fermé']];
  const out: any[] = [];
  for (let p = 0; p + 60 <= b.length && out.length < max;) { const n = b.readUInt32LE(p); if (!n) { p = (p + 8) & ~7; if (p % 4096 === 0 || b.readUInt32LE(p) === 0) { let q = p; while (q + 4096 <= b.length && b.subarray(q, q + 4096).every((x) => x === 0)) q += 4096; p = q > p ? q : p; } continue; } if (n < 60 || n > 65536 || p + n > b.length) { p += 8; continue; } const v = b.readUInt16LE(p + 4); if (v === 2) { const nl = b.readUInt16LE(p + 56), no = b.readUInt16LE(p + 58), r = b.readUInt32LE(p + 40); out.push({ date: ft(b, p + 32), nom: b.toString('utf16le', p + no, p + no + nl), raisons: R.filter(([x]) => r & x).map(([, t]) => t).join(', '), fichier: (b.readBigUInt64LE(p + 8) & 0xffffffffffffn).toString(), parent: (b.readBigUInt64LE(p + 16) & 0xffffffffffffn).toString(), usn: b.readBigUInt64LE(p + 24).toString() }); } else if (v === 3) { const nl = b.readUInt16LE(p + 72), no = b.readUInt16LE(p + 74), r = b.readUInt32LE(p + 56); out.push({ date: ft(b, p + 48), nom: b.toString('utf16le', p + no, p + no + nl), raisons: R.filter(([x]) => r & x).map(([, t]) => t).join(', '), fichier: b.toString('hex', p + 8, p + 24), usn: b.readBigUInt64LE(p + 40).toString() }); } p += Math.ceil(n / 8) * 8; }
  return out;
}
/** Rapports d'incident Apple (.ips) et .crash texte. */
export function parseIps(t: string): any {
  const i = t.indexOf('\n');
  try { const h = JSON.parse(t.slice(0, i)); const j = JSON.parse(t.slice(i + 1)); const im = j.usedImages ?? []; return { entete: h, processus: j.procName, systeme: j.osVersion, exception: j.exception, terminaison: j.termination, fil_fautif: j.faultingThread, pile: (j.threads?.[j.faultingThread]?.frames ?? []).slice(0, 40).map((f: any) => `${im[f.imageIndex]?.name ?? '?'} +${f.imageOffset}${f.symbol ? ` ${f.symbol}+${f.symbolLocation}` : ''}${f.sourceFile ? ` (${f.sourceFile}:${f.sourceLine})` : ''}`), images: im.map((x: any) => ({ nom: x.name, base: x.base && '0x' + x.base.toString(16), uuid: x.uuid, arch: x.arch })).slice(0, 200) }; } catch { /* format texte */ }
  const g = (re: RegExp) => t.match(re)?.[1]?.trim();
  return { processus: g(/^Process:\s*(.+)$/m), systeme: g(/^OS Version:\s*(.+)$/m), exception: g(/^Exception Type:\s*(.+)$/m), codes: g(/^Exception Codes:\s*(.+)$/m), terminaison: g(/^Termination Reason:\s*(.+)$/m), fil_fautif: g(/^(?:Triggered by Thread|Crashed Thread):\s*(\d+)/m), pile: (t.match(/^Thread \d+.*Crashed:.*\n((?:\d+ .*\n)+)/m)?.[1] ?? '').trim().split('\n').slice(0, 40), images: [...t.matchAll(/^\s*(0x[0-9a-f]+) -\s+(0x[0-9a-f]+)\s+(\S+).*<([0-9a-fA-F-]+)>/gm)].slice(0, 200).map((m) => ({ base: m[1], nom: m[3], uuid: m[4] })) };
}
