// Formats de données isolés : NumPy, TensorFlow Lite, DICOM, EVT, .DS_Store, WAL SQLite, tas Java, RTF, courriel, Palm/Kindle,
// DjVu, Bluetooth HCI, snoop, vbmeta Android, vidages noyau Windows ; en-têtes de clés et de contenus chiffrés.
import { createHash } from 'node:crypto';
import { Bin, hex, human } from '../util/bin.ts';
import { Fb } from './tables.ts';
import { inflate } from '../archive/codecs.ts';

const L = (b: Buffer, o: number, n: number) => b.toString('latin1', o, Math.min(b.length, o + n));
const clean = (s: string) => s.replace(/\0[\s\S]*$/, '').replace(/[\x00-\x08\x0b-\x1f]/g, ' ').trim();
const iso = (ms: number) => { try { return new Date(ms).toISOString(); } catch { return String(ms); } };

// ---------- Modèles ----------
export function npy(b: Buffer): any {
  const v = b[6], hl = v === 1 ? b.readUInt16LE(8) : b.readUInt32LE(8), hs = v === 1 ? 10 : 12, h = b.toString('latin1', hs, hs + hl), descr = h.match(/'descr':\s*'([^']+)'/)?.[1] ?? h.match(/'descr':\s*(\[.*?\])\s*,\s*'fortran/)?.[1] ?? '', shape = (h.match(/'shape':\s*\(([^)]*)\)/)?.[1] ?? '').split(',').map((s) => s.trim()).filter(Boolean).map(Number), fortran = /'fortran_order':\s*True/.test(h), n = shape.reduce((a, c) => a * c, 1), p = hs + hl, m = descr.match(/^([<>|=])([a-zA-Z])(\d+)$/), out: any = { format: `NumPy ${v}.${b[7]}`, type: descr, forme: shape.join('×') || 'scalaire', ordre: fortran ? 'Fortran' : 'C', valeurs: n, octets: b.length - p };
  if (m) {
    const le = m[1] !== '>', k = m[2], w = Number(m[3]), rd = (o: number): number => (k === 'f' ? (w === 8 ? (le ? b.readDoubleLE(o) : b.readDoubleBE(o)) : w === 4 ? (le ? b.readFloatLE(o) : b.readFloatBE(o)) : NaN) : k === 'b' ? b[o] : w > 6 ? Number(k === 'u' ? (le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)) : le ? b.readBigInt64LE(o) : b.readBigInt64BE(o)) : k === 'u' ? (le ? b.readUIntLE(o, w) : b.readUIntBE(o, w)) : le ? b.readIntLE(o, w) : b.readIntBE(o, w));
    if ('fiub'.includes(k) && w <= 8) { let lo = Infinity, hi = -Infinity, sum = 0, c = 0; const lim = Math.min(n, 2_000_000, Math.floor((b.length - p) / w)); for (let i = 0; i < lim; i++) { const x = rd(p + i * w); if (Number.isNaN(x)) continue; if (x < lo) lo = x; if (x > hi) hi = x; sum += x; c++; } if (c) Object.assign(out, { min: lo, max: hi, moyenne: Number((sum / c).toPrecision(8)), premieres: Array.from({ length: Math.min(16, lim) }, (_, i) => rd(p + i * w)), ...(lim < n ? { remarque: `statistiques sur les ${lim} premières valeurs` } : {}) }); }
    else if (k === 'U') out.premieres = Array.from({ length: Math.min(12, n) }, (_, i) => { let s = ''; for (let j = 0; j < w; j++) { const c = le ? b.readUInt32LE(p + (i * w + j) * 4) : b.readUInt32BE(p + (i * w + j) * 4); if (!c) break; s += String.fromCodePoint(c); } return s; });
    else if (k === 'S') out.premieres = Array.from({ length: Math.min(12, n) }, (_, i) => clean(L(b, p + i * w, w)));
  }
  return out;
}
const TFL = 'ADD AVERAGE_POOL_2D CONCATENATION CONV_2D DEPTHWISE_CONV_2D DEPTH_TO_SPACE DEQUANTIZE EMBEDDING_LOOKUP FLOOR FULLY_CONNECTED HASHTABLE_LOOKUP L2_NORMALIZATION L2_POOL_2D LOCAL_RESPONSE_NORMALIZATION LOGISTIC LSH_PROJECTION LSTM MAX_POOL_2D MUL RELU RELU_N1_TO_1 RELU6 RESHAPE RESIZE_BILINEAR RNN SOFTMAX SPACE_TO_DEPTH SVDF TANH CONCAT_EMBEDDINGS SKIP_GRAM CALL CUSTOM EMBEDDING_LOOKUP_SPARSE PAD UNIDIRECTIONAL_SEQUENCE_RNN GATHER BATCH_TO_SPACE_ND SPACE_TO_BATCH_ND TRANSPOSE MEAN SUB DIV SQUEEZE UNIDIRECTIONAL_SEQUENCE_LSTM STRIDED_SLICE BIDIRECTIONAL_SEQUENCE_RNN EXP TOPK_V2 SPLIT LOG_SOFTMAX DELEGATE BIDIRECTIONAL_SEQUENCE_LSTM CAST PRELU MAXIMUM ARG_MAX MINIMUM LESS NEG PADV2 GREATER GREATER_EQUAL LESS_EQUAL SELECT SLICE SIN TRANSPOSE_CONV SPARSE_TO_DENSE TILE EXPAND_DIMS EQUAL NOT_EQUAL LOG SUM SQRT RSQRT SHAPE POW ARG_MIN FAKE_QUANT REDUCE_PROD REDUCE_MAX PACK LOGICAL_OR ONE_HOT LOGICAL_AND LOGICAL_NOT UNPACK REDUCE_MIN FLOOR_DIV REDUCE_ANY SQUARE ZEROS_LIKE FILL FLOOR_MOD RANGE RESIZE_NEAREST_NEIGHBOR LEAKY_RELU SQUARED_DIFFERENCE MIRROR_PAD ABS SPLIT_V UNIQUE CEIL REVERSE_V2 ADD_N GATHER_ND COS WHERE RANK ELU REVERSE_SEQUENCE MATRIX_DIAG QUANTIZE MATRIX_SET_DIAG ROUND HARD_SWISH IF WHILE NON_MAX_SUPPRESSION_V4 NON_MAX_SUPPRESSION_V5 SCATTER_ND SELECT_V2 DENSIFY SEGMENT_SUM BATCH_MATMUL PLACEHOLDER_FOR_GREATER_OP_CODES CUMSUM CALL_ONCE BROADCAST_TO RFFT2D CONV_3D IMAG REAL COMPLEX_ABS HASHTABLE HASHTABLE_FIND HASHTABLE_IMPORT HASHTABLE_SIZE REDUCE_ALL CONV_3D_TRANSPOSE VAR_HANDLE READ_VARIABLE ASSIGN_VARIABLE BROADCAST_ARGS RANDOM_STANDARD_NORMAL BUCKETIZE RANDOM_UNIFORM MULTINOMIAL GELU DYNAMIC_UPDATE_SLICE RELU_0_TO_1 UNSORTED_SEGMENT_PROD UNSORTED_SEGMENT_MAX UNSORTED_SEGMENT_SUM ATAN2 UNSORTED_SEGMENT_MIN SIGN BITCAST BITWISE_XOR RIGHT_SHIFT'.split(' ');
const TFT = ['float32', 'float16', 'int32', 'uint8', 'int64', 'string', 'bool', 'int16', 'complex64', 'int8', 'float64', 'complex128', 'uint64', 'resource', 'variant', 'uint32', 'uint16', 'int4', 'bfloat16'];
export function tflite(b: Buffer): any {
  const m = Fb.root(b), ops = m.tabs(1).map((o) => { const dep = o.i8(0), code = o.i32(3, 0), c = Math.max(dep, code); return { nom: c === 32 ? `CUSTOM:${o.str(1)}` : TFL[c] ?? `op ${c}`, version: o.i32(2, 1) }; }), bufs = m.tabs(4), used: Record<string, number> = {}, tensors: any[] = [];
  let params = 0;
  const subs = m.tabs(2).map((g, gi) => { const ts = g.tabs(0).map((t, i) => { const shape = t.ints(0), ty = TFT[t.i8(1)] ?? t.i8(1), bi = t.u32(2), sz = bufs[bi]?.vec(0).n ?? 0; if (sz) params += shape.reduce((a, c) => a * Math.max(1, c), 1); const r = { sous_graphe: gi, indice: i, nom: t.str(3), dims: shape.join('×'), type: ty, poids: sz || '' }; tensors.push(r); return r; }); const on = g.tabs(3).map((o) => { const k = ops[o.u32(0)]?.nom ?? '?'; used[k] = (used[k] ?? 0) + 1; return k; }); const nm = (l: number[]) => l.map((i) => (ts[i] ? `${ts[i].nom} ${ts[i].type}[${ts[i].dims}]` : String(i))); return { nom: g.str(4), tenseurs: ts.length, entrees: nm(g.ints(1)), sorties: nm(g.ints(2)), operations: on.length }; });
  return { format: `TensorFlow Lite v${m.u32(0)}`, description: m.str(3), sous_graphes: subs, operateurs: used, parametres: params, metadonnees: m.tabs(6).map((x) => x.str(0)), tenseurs: tensors.length, liste: tensors };
}

// ---------- DICOM ----------
const DCM: Record<string, string> = { '0002,0002': 'classe SOP', '0002,0010': 'syntaxe de transfert', '0002,0012': 'implémentation', '0002,0013': 'version', '0008,0005': 'jeu de caractères', '0008,0008': 'type d’image', '0008,0016': 'classe SOP', '0008,0020': 'date de l’étude', '0008,0021': 'date de la série', '0008,0030': 'heure de l’étude', '0008,0050': 'numéro d’accès', '0008,0060': 'modalité', '0008,0070': 'fabricant', '0008,0080': 'établissement', '0008,0090': 'médecin demandeur', '0008,1010': 'station', '0008,1030': 'description de l’étude', '0008,103e': 'description de la série', '0008,1090': 'modèle', '0010,0010': 'nom du patient', '0010,0020': 'identifiant du patient', '0010,0030': 'date de naissance', '0010,0040': 'sexe', '0010,1010': 'âge', '0010,1030': 'poids', '0018,0015': 'région', '0018,0050': 'épaisseur', '0018,0060': 'kV', '0018,1000': 'numéro de série', '0018,1020': 'logiciel', '0018,1030': 'protocole', '0020,000d': 'UID d’étude', '0020,000e': 'UID de série', '0020,0010': 'étude', '0020,0011': 'série', '0020,0013': 'instance', '0020,0032': 'position', '0020,0037': 'orientation', '0028,0002': 'échantillons', '0028,0004': 'photométrie', '0028,0008': 'images', '0028,0010': 'lignes', '0028,0011': 'colonnes', '0028,0030': 'espacement', '0028,0100': 'bits alloués', '0028,0101': 'bits utilisés', '0028,0103': 'signé', '0028,1050': 'centre', '0028,1051': 'largeur', '0028,1052': 'ordonnée', '0028,1053': 'pente', '7fe0,0010': 'pixels' };
const TS: Record<string, string> = { '1.2.840.10008.1.2': 'implicite petit-boutiste', '1.2.840.10008.1.2.1': 'explicite petit-boutiste', '1.2.840.10008.1.2.1.99': 'dégonflé', '1.2.840.10008.1.2.2': 'explicite gros-boutiste', '1.2.840.10008.1.2.4.50': 'JPEG de base', '1.2.840.10008.1.2.4.70': 'JPEG sans perte', '1.2.840.10008.1.2.4.80': 'JPEG-LS sans perte', '1.2.840.10008.1.2.4.90': 'JPEG 2000 sans perte', '1.2.840.10008.1.2.4.91': 'JPEG 2000', '1.2.840.10008.1.2.5': 'RLE' };
export function dicom(b: Buffer): any {
  let p = L(b, 128, 4) === 'DICM' ? 132 : 4, le = true, exp = true, body = b;
  const out: any[] = [], long = new Set(['OB', 'OW', 'OF', 'OD', 'OL', 'SQ', 'UT', 'UN', 'UC', 'UR', 'OV']);
  let ts = '', switched = false;
  const u16 = (o: number) => (le ? body.readUInt16LE(o) : body.readUInt16BE(o)), u32 = (o: number) => (le ? body.readUInt32LE(o) : body.readUInt32BE(o));
  for (let n = 0; p + 8 <= body.length && n < 5000; n++) {
    let g = body.readUInt16LE(p);
    if (g !== 2 && !switched) { switched = true; if (ts === '1.2.840.10008.1.2') exp = false; else if (ts === '1.2.840.10008.1.2.2') le = false; else if (ts === '1.2.840.10008.1.2.1.99') { body = Buffer.concat([body.subarray(0, p), inflate(body.subarray(p))]); } }
    g = u16(p);
    const e = u16(p + 2), id = `${g.toString(16).padStart(4, '0')},${e.toString(16).padStart(4, '0')}`;
    let vr = '', len: number, h: number;
    if (g === 0xfffe) { len = u32(p + 4); h = 8; if (len === 0xffffffff || e !== 0xe000) len = 0; p += h; continue; }
    if (exp) { vr = L(body, p + 4, 2); if (long.has(vr)) { len = u32(p + 8); h = 12; } else { len = u16(p + 6); h = 8; } } else { len = u32(p + 4); h = 8; }
    const o = p + h;
    if (vr === 'SQ' || len === 0xffffffff) { out.push({ etiquette: id, nom: DCM[id] ?? '', vr: vr || 'SQ', valeur: id === '7fe0,0010' ? '(pixels compressés)' : '(séquence)' }); if (id === '7fe0,0010') break; p = o; continue; }
    if (o + len > body.length) { out.push({ etiquette: id, nom: DCM[id] ?? '', vr, valeur: `(tronqué, ${len} octets)` }); break; }
    const d = body.subarray(o, o + len), val = vr === 'US' || (!exp && len === 2 && /^0028/.test(id)) ? (len >= 2 ? u16(o) : '') : vr === 'UL' ? u32(o) : vr === 'SS' ? (le ? d.readInt16LE(0) : d.readInt16BE(0)) : vr === 'FD' && len === 8 ? (le ? d.readDoubleLE(0) : d.readDoubleBE(0)) : vr === 'FL' && len === 4 ? (le ? d.readFloatLE(0) : d.readFloatBE(0)) : len > 256 ? `(${len} octets)` : clean(d.toString('latin1'));
    if (id === '0002,0010') ts = String(val);
    out.push({ etiquette: id, nom: DCM[id] ?? '', vr, valeur: id === '0002,0010' ? `${val} (${TS[val] ?? '?'})` : val });
    p = o + len;
    if (id === '7fe0,0010') break;
  }
  return { format: 'DICOM', syntaxe: TS[ts] ?? ts, elements: out.length, contient_des_donnees_personnelles: out.some((x) => /^0010,/.test(x.etiquette) && x.valeur) ? 'oui (patient)' : 'non', liste: out };
}

// ---------- Windows ----------
export function evt(b: Buffer, max = 1000): any {
  const T: Record<number, string> = { 1: 'erreur', 2: 'avertissement', 4: 'information', 8: 'audit réussi', 16: 'audit échoué' }, out: any[] = [];
  let total = 0;
  for (let p = b.indexOf('LfLe', 48, 'latin1'); p >= 4; p = b.indexOf('LfLe', p + 4, 'latin1')) {
    const o = p - 4, n = b.readUInt32LE(o);
    if (n < 0x38 || o + n > b.length || b.readUInt32LE(o + n - 4) !== n) continue;
    total++;
    if (out.length >= max) continue;
    const w = (q: number) => { let e = q; while (e + 1 < o + n && b.readUInt16LE(e)) e += 2; return [b.toString('utf16le', q, e), e + 2] as const; };
    const [src, q1] = w(o + 56), [pc] = w(q1), cnt = b.readUInt16LE(o + 26); let q = o + b.readUInt32LE(o + 36); const s: string[] = [];
    for (let i = 0; i < cnt && q < o + n; i++) { const [x, e] = w(q); s.push(x); q = e; }
    out.push({ numero: b.readUInt32LE(o + 8), date: iso(b.readUInt32LE(o + 12) * 1000), evenement: b.readUInt32LE(o + 20) & 0xffff, genre: T[b.readUInt16LE(o + 24)] ?? b.readUInt16LE(o + 24), source: src, ordinateur: pc, donnees: s.join(' | ').slice(0, 400) });
  }
  return { format: 'Journal Windows (EVT)', evenements: total, liste: out };
}
const BUG: Record<number, string> = { 0x0a: 'IRQL_NOT_LESS_OR_EQUAL', 0x1a: 'MEMORY_MANAGEMENT', 0x1e: 'KMODE_EXCEPTION_NOT_HANDLED', 0x3b: 'SYSTEM_SERVICE_EXCEPTION', 0x50: 'PAGE_FAULT_IN_NONPAGED_AREA', 0x7a: 'KERNEL_DATA_INPAGE_ERROR', 0x7b: 'INACCESSIBLE_BOOT_DEVICE', 0x7e: 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED', 0x7f: 'UNEXPECTED_KERNEL_MODE_TRAP', 0x8e: 'KERNEL_MODE_EXCEPTION_NOT_HANDLED', 0x9f: 'DRIVER_POWER_STATE_FAILURE', 0xa0: 'INTERNAL_POWER_ERROR', 0xc2: 'BAD_POOL_CALLER', 0xc4: 'DRIVER_VERIFIER_DETECTED_VIOLATION', 0xc5: 'DRIVER_CORRUPTED_EXPOOL', 0xd1: 'DRIVER_IRQL_NOT_LESS_OR_EQUAL', 0xef: 'CRITICAL_PROCESS_DIED', 0xf4: 'CRITICAL_OBJECT_TERMINATION', 0x116: 'VIDEO_TDR_FAILURE', 0x124: 'WHEA_UNCORRECTABLE_ERROR', 0x133: 'DPC_WATCHDOG_VIOLATION', 0x139: 'KERNEL_SECURITY_CHECK_FAILURE', 0x154: 'UNEXPECTED_STORE_EXCEPTION', 0xe2: 'MANUALLY_INITIATED_CRASH' };
export function kernelDump(b: Buffer): any { const w = L(b, 0, 8) === 'PAGEDU64', u = (o: number) => b.readUInt32LE(o), q = (o: number) => '0x' + b.readBigUInt64LE(o).toString(16), code = w ? u(0x38) : u(0x28), T: Record<number, string> = { 1: 'complet', 2: 'noyau', 3: 'en-tête', 4: 'petit (triage)', 5: 'complet par plages', 6: 'noyau par plages' }, ft = Number(b.readBigUInt64LE(w ? 0xfa8 : 0xfc0)); return { format: `vidage mémoire Windows ${w ? 64 : 32} bits`, systeme: `${u(8)}.${u(12)}`, machine: ({ 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64' } as any)[u(w ? 0x30 : 0x20)] ?? hex(u(w ? 0x30 : 0x20)), processeurs: u(w ? 0x34 : 0x24), code_arret: `${hex(code)} ${BUG[code] ?? ''}`.trim(), parametres: w ? [0x40, 0x48, 0x50, 0x58].map(q) : [0x2c, 0x30, 0x34, 0x38].map((o) => hex(u(o))), genre: T[u(w ? 0xf98 : 0xf88)] ?? u(w ? 0xf98 : 0xf88), base_repertoire: w ? q(0x10) : hex(u(0x10)), modules: w ? q(0x20) : hex(u(0x18)), date: ft ? iso(ft / 10000 - 11644473600000) : undefined }; }

// ---------- macOS ----------
export function dsStore(b: Buffer): any {
  const a = L(b, 4, 4) === 'Bud1' ? 4 : 0, info = a + b.readUInt32BE(a + 4), n = b.readUInt32BE(info), addr = (id: number) => b.readUInt32BE(info + 8 + id * 4), toc: Record<string, number> = {};
  let p = info + 8 + Math.ceil(n / 256) * 1024;
  const nt = b.readUInt32BE(p); p += 4;
  for (let i = 0; i < nt; i++) { const l = b[p]; toc[L(b, p + 1, l)] = b.readUInt32BE(p + 1 + l); p += 5 + l; }
  const block = (id: number) => { const v = addr(id); return a + (v & ~0x1f); }, out: any[] = [], root = block(toc.DSDB), K: Record<string, string> = { Iloc: 'position de l’icône', bwsp: 'fenêtre', icvp: 'vue en icônes', lsvp: 'vue en liste', lsvC: 'vue en liste', vSrn: 'version', dilc: 'position (bureau)', BKGD: 'fond', icgo: 'options', fwi0: 'fenêtre (ancienne)', cmmt: 'commentaire Spotlight', logS: 'taille logique', lg1S: 'taille logique', phyS: 'taille physique', ph1S: 'taille physique', modD: 'date', moDD: 'date', ptbL: 'emplacement d’origine (corbeille)', ptbN: 'nom d’origine (corbeille)', dscl: 'dossier déplié', vstl: 'style de vue', pict: 'image', info: 'informations' };
  const node = (id: number, d: number): void => {
    if (d > 20 || out.length > 20000) return;
    let q = block(id); const next = b.readUInt32BE(q), c = b.readUInt32BE(q + 4); q += 8;
    for (let i = 0; i < c; i++) {
      if (next) { node(b.readUInt32BE(q), d + 1); q += 4; }
      const nl = b.readUInt32BE(q), nm = Buffer.from(b.subarray(q + 4, q + 4 + nl * 2)).swap16().toString('utf16le'); q += 4 + nl * 2;
      const id2 = L(b, q, 4), ty = L(b, q + 4, 4); q += 8;
      let v: any;
      switch (ty) { case 'bool': v = b[q] !== 0; q += 1; break; case 'long': case 'shor': v = b.readUInt32BE(q); q += 4; break; case 'type': v = L(b, q, 4); q += 4; break; case 'comp': case 'dutc': v = ty === 'dutc' ? iso(Number(b.readBigUInt64BE(q)) / 65536 * 1000 - 2082844800000) : Number(b.readBigUInt64BE(q)); q += 8; break; case 'ustr': { const l = b.readUInt32BE(q); v = Buffer.from(b.subarray(q + 4, q + 4 + l * 2)).swap16().toString('utf16le'); q += 4 + l * 2; break; } case 'blob': { const l = b.readUInt32BE(q); const d2 = b.subarray(q + 4, q + 4 + l); v = id2 === 'Iloc' && l >= 8 ? `x ${d2.readUInt32BE(0)}, y ${d2.readUInt32BE(4)}` : L(d2, 0, 6) === 'bplist' ? `plist (${l} octets)` : id2 === 'modD' || id2 === 'moDD' ? (l >= 8 ? iso(d2.readDoubleLE(0) * 1000 + 978307200000) : d2.toString('hex')) : l <= 32 ? d2.toString('hex') : `${l} octets`; q += 4 + l; break; } default: throw new Error(`.DS_Store : type ${ty}`); }
      out.push({ fichier: nm, propriete: K[id2] ?? id2, valeur: v });
    }
    if (next) node(next, d + 1);
  };
  node(b.readUInt32BE(root), 0);
  return { format: '.DS_Store', fichiers: [...new Set(out.map((x) => x.fichier))], enregistrements: out.length, liste: out };
}
export function sqliteWal(b: Buffer): any {
  const ps = b.readUInt32BE(8) === 1 ? 65536 : b.readUInt32BE(8), s1 = b.readUInt32BE(16), s2 = b.readUInt32BE(20), K: Record<number, string> = { 2: 'index (nœud)', 5: 'table (nœud)', 10: 'index (feuille)', 13: 'table (feuille)' }, pages = new Map<number, number>(), commits: any[] = [], texts = new Set<string>();
  let n = 0, stale = 0;
  for (let p = 32; p + 24 + ps <= b.length; p += 24 + ps) {
    if (b.readUInt32BE(p + 8) !== s1 || b.readUInt32BE(p + 12) !== s2) { stale++; continue; }
    n++;
    const pg = b.readUInt32BE(p), c = b.readUInt32BE(p + 4); pages.set(pg, (pages.get(pg) ?? 0) + 1);
    if (c) commits.push({ trame: n, pages_base: c });
    const h = p + 24 + (pg === 1 ? 100 : 0); if (texts.size < 12) texts.add(K[b[h]] ?? `autre (${b[h]})`);
  }
  return { format: 'Journal WAL SQLite', version: b.readUInt32BE(4), page: ps, point_de_controle: b.readUInt32BE(12), trames: n, trames_anciennes: stale, validations: commits.length, pages_modifiees: pages.size, genres: [...texts], pages: [...pages].slice(0, 400).map(([k, v]) => ({ page: k, versions: v })), remarque: 'ouvrez la base voisine (sqlite) : SQLite y applique ce journal' };
}

// ---------- Tas Java (HPROF) ----------
export function hprof(b: Buffer): any {
  const z = b.indexOf(0), ids = b.readUInt32BE(z + 1), ts = Number(b.readBigUInt64BE(z + 5)), R = (o: number) => (ids === 8 ? Number(b.readBigUInt64BE(o)) : b.readUInt32BE(o)), str = new Map<number, string>(), cls = new Map<number, string>(), inst = new Map<number, [number, number]>(), prim = new Map<number, [number, number]>(), roots: Record<string, number> = {}, SZ: Record<number, number> = { 2: ids, 4: 1, 5: 2, 6: 4, 7: 8, 8: 1, 9: 2, 10: 4, 11: 8 }, PN: Record<number, string> = { 4: 'boolean[]', 5: 'char[]', 6: 'float[]', 7: 'double[]', 8: 'byte[]', 9: 'short[]', 10: 'int[]', 11: 'long[]' }, RT: Record<number, [string, number]> = { 0xff: ['inconnue', 0], 1: ['JNI globale', ids], 2: ['JNI locale', 8], 3: ['pile Java', 8], 4: ['pile native', 4], 5: ['classe système', 0], 6: ['bloc de fil', 4], 7: ['moniteur', 0], 8: ['fil', 8] };
  let objs = 0, bytes = 0, threads = 0, frames = 0, err: string | undefined;
  const add = (m: Map<number, [number, number]>, k: number, s: number) => { const v = m.get(k); if (v) { v[0]++; v[1] += s; } else m.set(k, [1, s]); objs++; bytes += s; };
  const heap = (p: number, e: number): void => {
    while (p < e) {
      const t = b[p++];
      if (RT[t]) { roots[RT[t][0]] = (roots[RT[t][0]] ?? 0) + 1; p += ids + RT[t][1]; continue; }
      switch (t) {
        case 0x20: { p += ids + 4 + 6 * ids + 4; let n = b.readUInt16BE(p); p += 2; for (let i = 0; i < n; i++) p += 3 + (SZ[b[p + 2]] ?? 0); n = b.readUInt16BE(p); p += 2; for (let i = 0; i < n; i++) p += ids + 1 + (SZ[b[p + ids]] ?? 0); n = b.readUInt16BE(p); p += 2 + n * (ids + 1); break; }
        case 0x21: { const c = R(p + ids + 4), n = b.readUInt32BE(p + 2 * ids + 4); add(inst, c, n); p += 2 * ids + 8 + n; break; }
        case 0x22: { const n = b.readUInt32BE(p + ids + 4), c = R(p + ids + 8); add(inst, c, n * ids); p += 2 * ids + 8 + n * ids; break; }
        case 0x23: { const n = b.readUInt32BE(p + ids + 4), ty = b[p + ids + 8]; add(prim, ty, n * (SZ[ty] ?? 1)); p += ids + 9 + n * (SZ[ty] ?? 1); break; }
        case 0xfe: p += 4 + ids; break; // HEAP DUMP INFO (Android)
        case 0x89: case 0x8a: case 0x8b: case 0x8d: case 0x90: p += ids; break;
        case 0x8e: p += ids + 8; break;
        case 0xc3: p += ids + 9; break;
        default: throw new Error(`sous-enregistrement 0x${t.toString(16)}`);
      }
    }
  };
  try {
    for (let p = z + 13; p + 9 <= b.length;) {
      const t = b[p], n = b.readUInt32BE(p + 5), o = p + 9, e = Math.min(b.length, o + n);
      if (t === 1) str.set(R(o), b.toString('utf8', o + ids, e)); else if (t === 2) cls.set(R(o + 4), str.get(R(o + 8 + ids)) ?? ''); else if (t === 4) frames++; else if (t === 5) threads++; else if (t === 0xc || t === 0x1c) heap(o, e);
      p = o + n;
    }
  } catch (x: any) { err = x.message; }
  const top = [...[...inst].map(([k, v]) => ({ classe: (cls.get(k) ?? hex(k)).replace(/\//g, '.'), objets: v[0], octets: v[1] })), ...[...prim].map(([k, v]) => ({ classe: PN[k] ?? `type ${k}`, objets: v[0], octets: v[1] }))].sort((x, y) => y.octets - x.octets);
  return { format: L(b, 0, z), identifiants: ids * 8 + ' bits', date: iso(ts), classes: cls.size, objets: objs, octets: human(bytes), racines: roots, piles: threads, cadres: frames, par_classe: top.slice(0, 300), ...(err ? { erreur: err } : {}) };
}

// ---------- Documents ----------
/** Texte et objets d'un RTF. */
export function rtf(b: Buffer): { info: any; objects: { name: string; data: Buffer; cls: string }[] } {
  const s = b.toString('latin1'), objects: { name: string; data: Buffer; cls: string }[] = [], ctl = new Map<string, number>();
  for (const m of s.matchAll(/\\([a-z]{2,32})-?\d*/g)) ctl.set(m[1], (ctl.get(m[1]) ?? 0) + 1);
  for (const m of s.matchAll(/\\objdata\b/g)) {
    let p = m.index! + m[0].length, d = 1, h = '';
    for (; p < s.length && d > 0 && h.length < 64e6; p++) { const c = s[p]; if (c === '{') d++; else if (c === '}') d--; else if (c === '\\') { const bm = s.slice(p).match(/^\\bin(\d+) ?/); if (bm) { const n = Number(bm[1]); h += Buffer.from(s.slice(p + bm[0].length, p + bm[0].length + n), 'latin1').toString('hex'); p += bm[0].length + n - 1; } else { const q = s.slice(p).match(/^\\(?:'[0-9a-f]{2}|[a-z]+-?\d* ?|.)/i); p += (q?.[0].length ?? 1) - 1; } } else if (/[0-9a-fA-F]/.test(c)) h += c; }
    const raw = Buffer.from(h.slice(0, h.length & ~1), 'hex');
    let cls = '', data = raw, name = `objet${objects.length + 1}.bin`;
    try { const id = raw.readUInt32LE(4), cl = raw.readUInt32LE(8); if (id === 2 || id === 1) { cls = clean(L(raw, 12, cl)); let q = 12 + cl; q += 4 + raw.readUInt32LE(q); q += 4 + raw.readUInt32LE(q); const n = raw.readUInt32LE(q); data = raw.subarray(q + 4, q + 4 + n); if (/^package$/i.test(cls)) { let k = 2; const cs = () => { const e = data.indexOf(0, k), v = L(data, k, e - k); k = e + 1; return v; }; const label = cs(), path = cs(); k += 4; const tl = data.readUInt32LE(k); k += 4; const tmp = L(data, k, tl); k += tl; void path; void tmp; const sz = data.readUInt32LE(k); name = label || name; data = data.subarray(k + 4, k + 4 + sz); } } } catch { /* objet atypique */ }
    objects.push({ name: name.replace(/[\\/:*?"<>|]/g, '_'), data: Buffer.from(data), cls });
  }
  const pics = [...s.matchAll(/\\(pngblip|jpegblip|emfblip|wmetafile\d*|dibitmap\d*)/g)].map((m) => m[1]), info = Object.fromEntries([...s.matchAll(/\{\\(title|author|company|operator|subject|keywords|doccomm) ([^{}]*)\}/g)].map((m) => [m[1], m[2]])), date = (k: string) => { const m = s.match(new RegExp(`\\\\${k}\\\\yr(\\d+)\\\\mo(\\d+)\\\\dy(\\d+)(?:\\\\hr(\\d+)\\\\min(\\d+))?`)); return m ? `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')} ${m[4] ?? '00'}:${(m[5] ?? '0').padStart(2, '0')}` : undefined; };
  const text = s.replace(/\{\\\*?\\?(?:fonttbl|colortbl|stylesheet|info|pict|objdata|themedata|colorschememapping|latentstyles|datastore|generator)[^{}]*(?:\{[^{}]*\}[^{}]*)*\}/g, '').replace(/\\par[d]?\b ?/g, '\n').replace(/\\'([0-9a-f]{2})/gi, (_m, x) => String.fromCharCode(parseInt(x, 16))).replace(/\\u(-?\d+)\??/g, (_m, x) => String.fromCharCode((Number(x) + 65536) % 65536)).replace(/\\[a-z]+-?\d* ?|[{}]|\\\*/gi, '').replace(/\n{3,}/g, '\n\n').trim();
  const alerts: string[] = [];
  if (objects.length) alerts.push(`${objects.length} objet(s) inclus`);
  if (/\\objupdate\b/.test(s)) alerts.push('mise à jour automatique d’un objet (\\objupdate)');
  if (/\\(?:template)\b/.test(s)) alerts.push(`modèle distant ou lié : ${s.match(/\\template ([^{}]+)/)?.[1] ?? ''}`);
  if (/DDEAUTO|\bDDE\b/.test(s)) alerts.push('champ DDE');
  if (!/^\{\\rtf1/.test(s)) alerts.push('signature RTF inhabituelle');
  return { info: { format: 'RTF', ...info, cree: date('creatim'), modifie: date('revtim'), imprime: date('printim'), generateur: s.match(/\\\*\\generator ([^;{}]+)/)?.[1], objets: objects.map((o) => ({ nom: o.name, classe: o.cls, taille: o.data.length })), images: pics.length, champs: [...s.matchAll(/\\fldinst\s*\{?([^{}]*)/g)].map((m) => m[1].replace(/\\[a-z]+\d* ?/g, '').trim()).filter(Boolean).slice(0, 40), points_d_attention: alerts, texte: text.slice(0, 20000) }, objects };
}
const qp = (s: string) => s.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_m, h) => String.fromCharCode(parseInt(h, 16)));
const words = (s: string) => s.replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=\s*/gi, (_m, cs, e, t) => { const d = e.toLowerCase() === 'b' ? Buffer.from(t, 'base64') : Buffer.from(qp(t.replace(/_/g, ' ')), 'latin1'); return /utf-?8/i.test(cs) ? d.toString('utf8') : d.toString('latin1'); });
export interface MailPart { name: string; type: string; data: Buffer; headers: Map<string, string> }
export function mail(b: Buffer): { headers: [string, string][]; parts: MailPart[] } {
  const parse = (s: string): { h: [string, string][]; body: string } => { const m = s.match(/\r?\n\r?\n/), e = m ? m.index! : s.length; return { h: s.slice(0, e).replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/).map((l) => { const i = l.indexOf(':'); return [l.slice(0, i).trim(), words(l.slice(i + 1).trim())] as [string, string]; }).filter((x) => x[0]), body: s.slice(e + (m?.[0].length ?? 0)) }; };
  const parts: MailPart[] = [], top = parse(b.toString('latin1'));
  const rec = (h: [string, string][], body: string, d: number): void => {
    const H = new Map(h.map(([k, v]) => [k.toLowerCase(), v])), ct = H.get('content-type') ?? 'text/plain', bd = ct.match(/boundary="?([^";]+)"?/i)?.[1];
    if (/^multipart\//i.test(ct) && bd && d < 20) { for (const p of body.split(`--${bd}`).slice(1)) { if (p.startsWith('--')) break; const q = parse(p.replace(/^\r?\n/, '')); rec(q.h, q.body, d + 1); } return; }
    const enc = (H.get('content-transfer-encoding') ?? '').toLowerCase(), data = enc === 'base64' ? Buffer.from(body.replace(/[^A-Za-z0-9+/=]/g, ''), 'base64') : enc === 'quoted-printable' ? Buffer.from(qp(body), 'latin1') : Buffer.from(body, 'latin1'), name = words(((H.get('content-disposition') ?? '') + ';' + ct).match(/(?:file)?name\*?="?([^";]+)"?/i)?.[1] ?? '').replace(/^utf-8''/i, '');
    if (/^message\/rfc822/i.test(ct) && d < 20) { const q = parse(data.toString('latin1')); rec(q.h, q.body, d + 1); return; }
    parts.push({ name, type: ct.split(';')[0].trim(), data, headers: H });
  };
  rec(top.h, top.body, 0);
  return { headers: top.h, parts };
}
export function mailInfo(b: Buffer): any {
  const m = mail(b), g = (k: string) => m.headers.filter(([n]) => n.toLowerCase() === k).map(([, v]) => v), txt = m.parts.filter((p) => /^text\//.test(p.type) && !p.name).map((p) => p.data.toString('utf8')), urls = [...new Set(txt.join('\n').match(/https?:\/\/[^\s"'<>)]+/g) ?? [])], from = g('from')[0] ?? '', rp = g('return-path')[0] ?? '', rt = g('reply-to')[0] ?? '', dom = (s: string) => s.match(/@([\w.-]+)/)?.[1]?.toLowerCase(), alerts: string[] = [];
  if (rp && dom(rp) && dom(from) && dom(rp) !== dom(from)) alerts.push(`Return-Path (${dom(rp)}) différent de l’expéditeur (${dom(from)})`);
  if (rt && dom(rt) !== dom(from)) alerts.push(`Reply-To (${dom(rt)}) différent de l’expéditeur (${dom(from)})`);
  for (const a of g('authentication-results')) for (const k of a.match(/(spf|dkim|dmarc)=\w+/g) ?? []) if (!/=(pass|none)$/.test(k)) alerts.push(k);
  for (const h of txt.join('\n').matchAll(/<a[^>]+href="(https?:\/\/([^/"]+)[^"]*)"[^>]*>\s*(https?:\/\/([^/<\s]+))/gi)) if (h[2].toLowerCase() !== h[4].toLowerCase()) alerts.push(`lien affiché ${h[4]} mais menant à ${h[2]}`);
  return { format: 'Message électronique', de: from, a: g('to')[0], cc: g('cc')[0], sujet: g('subject')[0], date: g('date')[0], identifiant: g('message-id')[0], client: g('x-mailer')[0] ?? g('user-agent')[0], chemin: g('received').map((r) => r.replace(/\s+/g, ' ').slice(0, 220)), authentification: g('authentication-results'), signature_dkim: g('dkim-signature').map((d) => `${d.match(/\bd=([^;]+)/)?.[1]} (${d.match(/\bs=([^;]+)/)?.[1]})`), parties: m.parts.map((p, i) => ({ n: i + 1, type: p.type, nom: p.name, taille: p.data.length, sha256: p.name ? createHash('sha256').update(p.data).digest('hex') : '' })), liens: urls.slice(0, 100), points_d_attention: alerts, texte: (txt.find((t) => t) ?? '').replace(/<style[\s\S]*?<\/style>|<[^>]+>/g, ' ').replace(/[ \t]+/g, ' ').replace(/\s*\n\s*\n\s*/g, '\n\n').slice(0, 8000) };
}
/** Livres Palm / Kindle (MOBI, AZW). */
export function palmRecords(b: Buffer): { name: string; type: string; recs: Buffer[] } { const n = b.readUInt16BE(76), off = Array.from({ length: n }, (_, i) => b.readUInt32BE(78 + i * 8)); return { name: clean(L(b, 0, 32)), type: L(b, 60, 8), recs: off.map((o, i) => b.subarray(o, off[i + 1] ?? b.length)) }; }
function palmDoc(d: Buffer): Buffer { const o: number[] = []; for (let p = 0; p < d.length;) { const c = d[p++]; if (c >= 1 && c <= 8) { for (let i = 0; i < c; i++) o.push(d[p++]); } else if (c < 0x80) o.push(c); else if (c >= 0xc0) o.push(0x20, c ^ 0x80); else { const w = (c << 8) | d[p++], dist = (w & 0x3fff) >> 3, n = (w & 7) + 3; for (let i = 0; i < n; i++) o.push(o[o.length - dist] ?? 0x20); } } return Buffer.from(o); }
export function mobi(b: Buffer): any {
  const p = palmRecords(b), r = p.recs[0], out: any = { format: p.type === 'BOOKMOBI' ? 'Kindle / Mobipocket' : `Palm ${p.type}`, nom: p.name, enregistrements: p.recs.length };
  if (p.type === 'BOOKMOBI' || p.type === 'TEXtREAd') {
    const comp = r.readUInt16BE(0), nt = r.readUInt16BE(8), enc = r.readUInt16BE(12); Object.assign(out, { compression: ({ 1: 'aucune', 2: 'PalmDOC', 17480: 'HUFF/CDIC' } as any)[comp] ?? comp, longueur: r.readUInt32BE(4), protection: enc ? `chiffré (type ${enc})` : 'aucune' });
    if (L(r, 16, 4) === 'MOBI') { const hl = r.readUInt32BE(20), to = r.readUInt32BE(84), tl = r.readUInt32BE(88); Object.assign(out, { version: r.readUInt32BE(36), titre: r.toString('utf8', to, to + tl), codage: r.readUInt32BE(28) }); if (r.readUInt32BE(128) & 0x40) { let q = 16 + hl; if (L(r, q, 4) === 'EXTH') { const n = r.readUInt32BE(q + 8); q += 12; const E: Record<number, string> = { 100: 'auteur', 101: 'editeur', 103: 'description', 104: 'isbn', 105: 'sujet', 106: 'date', 108: 'contributeur', 109: 'droits', 112: 'source', 113: 'asin', 503: 'titre_complet', 524: 'langue', 535: 'logiciel' }; for (let i = 0; i < n && q + 8 <= r.length; i++) { const t = r.readUInt32BE(q), l = r.readUInt32BE(q + 4); if (E[t]) out[E[t]] = r.toString('utf8', q + 8, q + l).slice(0, 500); q += l; } } } }
    if (!enc && (comp === 1 || comp === 2)) { const t = Buffer.concat(p.recs.slice(1, 1 + Math.min(nt, 8)).map((x) => (comp === 2 ? palmDoc(x) : x))); out.extrait = t.toString(out.codage === 65001 ? 'utf8' : 'latin1').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 3000); }
  }
  return out;
}
export function djvu(b: Buffer): any { const out: any = { format: 'DjVu', genre: L(b, 12, 4), pages: 0, blocs: {} }; const walk = (s: number, e: number, d: number): void => { for (let p = s; p + 8 <= e;) { const t = L(b, p, 4), n = b.readUInt32BE(p + 4), o = p + 8; out.blocs[t] = (out.blocs[t] ?? 0) + 1; if (t === 'FORM') { if (L(b, o, 4) === 'DJVU') out.pages++; if (d < 6) walk(o + 4, Math.min(e, o + n), d + 1); } else if (t === 'INFO' && !out.largeur) Object.assign(out, { largeur: b.readUInt16BE(o), hauteur: b.readUInt16BE(o + 2), dpi: b.readUInt16LE(o + 6) }); p = o + n + (n & 1); } }; walk(4, b.length, 0); return out; }

// ---------- Réseau ----------
const HCI: Record<number, string> = { 0x0401: 'Inquiry', 0x0405: 'Create Connection', 0x0406: 'Disconnect', 0x0c03: 'Reset', 0x0c13: 'Write Local Name', 0x1001: 'Read Local Version', 0x1009: 'Read BD ADDR', 0x2005: 'LE Set Random Address', 0x2006: 'LE Set Advertising Parameters', 0x2008: 'LE Set Advertising Data', 0x200a: 'LE Set Advertise Enable', 0x200b: 'LE Set Scan Parameters', 0x200c: 'LE Set Scan Enable', 0x200d: 'LE Create Connection', 0x2019: 'LE Start Encryption' };
const EVT: Record<number, string> = { 1: 'Inquiry Complete', 3: 'Connection Complete', 5: 'Disconnection Complete', 8: 'Encryption Change', 0x0e: 'Command Complete', 0x0f: 'Command Status', 0x13: 'Number Of Completed Packets', 0x3e: 'LE Meta', 0xff: 'fabricant' };
const ATT: Record<number, string> = { 1: 'Error', 2: 'Exchange MTU', 3: 'MTU Response', 4: 'Find Information', 5: 'Find Information Response', 6: 'Find By Type Value', 8: 'Read By Type', 9: 'Read By Type Response', 0x0a: 'Read', 0x0b: 'Read Response', 0x10: 'Read By Group Type', 0x11: 'Read By Group Type Response', 0x12: 'Write', 0x13: 'Write Response', 0x1b: 'Notification', 0x1d: 'Indication', 0x1e: 'Confirmation', 0x52: 'Write Command' };
export function btsnoop(b: Buffer, max = 5000): any {
  const dl = b.readUInt32BE(12), out: any[] = [], cnt: Record<string, number> = {}, devs = new Map<string, string>();
  let n = 0;
  const bd = (o: number) => [...b.subarray(o, o + 6)].reverse().map((x) => x.toString(16).padStart(2, '0')).join(':');
  for (let p = 16; p + 24 <= b.length; n++) {
    const incl = b.readUInt32BE(p + 4), fl = b.readUInt32BE(p + 8), ts = Number(b.readBigInt64BE(p + 16) / 1000n) - 62168256000000, d = p + 24;
    if (d + incl > b.length) break;
    let o = d, type = dl === 1002 ? b[o++] : fl & 2 ? (fl & 1 ? 4 : 1) : 2, desc = '';
    if (type === 1) { const op = b.readUInt16LE(o); desc = `commande ${HCI[op] ?? hex(op, 4)}`; if (op === 0x2008 || op === 0x0c13) desc += ` ${clean(L(b, o + 4, incl - 4)).slice(0, 40)}`; }
    else if (type === 4) { const ev = b[o], sub = b[o + 2]; desc = `événement ${EVT[ev] ?? hex(ev, 2)}`; if (ev === 0x3e) { desc += ` ${({ 1: 'Connection Complete', 2: 'Advertising Report', 3: 'Connection Update', 0x0a: 'Enhanced Connection Complete', 0x0d: 'Extended Advertising Report' } as any)[sub] ?? sub}`; if (sub === 2) { const a = bd(o + 6); let q = o + 13; const e = q + b[o + 12]; let nm = ''; while (q + 1 < e) { const l = b[q]; if (!l) break; if (b[q + 1] === 8 || b[q + 1] === 9) nm = clean(b.toString('utf8', q + 2, q + 1 + l)); q += 1 + l; } if (nm || !devs.has(a)) devs.set(a, nm || devs.get(a) || ''); desc += ` ${a} ${nm}`; } if (sub === 1 || sub === 0x0a) { const a = bd(o + 8); devs.set(a, devs.get(a) ?? ''); desc += ` ${a} (lien ${b.readUInt16LE(o + 4) & 0xfff})`; } } if (ev === 0x0e) { const op = b.readUInt16LE(o + 3); desc += ` ${HCI[op] ?? hex(op, 4)}`; } }
    else if (type === 2) { const hd = b.readUInt16LE(o) & 0xfff, cid = b.readUInt16LE(o + 6), q = o + 8; desc = `données lien ${hd} canal ${({ 1: 'signalisation', 4: 'ATT', 5: 'signalisation LE', 6: 'SMP' } as any)[cid] ?? hex(cid, 4)}`; if (cid === 4 && q < d + incl) { const c = b[q]; desc += ` ${ATT[c] ?? hex(c, 2)}`; if ([0x0a, 0x12, 0x1b, 0x1d, 0x52].includes(c)) desc += ` poignée ${hex(b.readUInt16LE(q + 1), 4)} ${b.toString('hex', q + 3, Math.min(d + incl, q + 35))}`; else if (c === 0x0b) desc += ` ${b.toString('hex', q + 1, Math.min(d + incl, q + 33))}`; } }
    else desc = `type ${type}`;
    const k = desc.replace(/ (?:[0-9a-f]{2}:){5}[0-9a-f]{2}.*| poignée .*| [0-9a-f]{8,}$|lien \d+ /g, ''); cnt[k] = (cnt[k] ?? 0) + 1;
    if (out.length < max) out.push({ n: n + 1, date: iso(ts), sens: fl & 1 ? '←' : '→', octets: incl, description: desc.trim() });
    p = d + incl;
  }
  return { format: 'Journal Bluetooth HCI (btsnoop)', liaison: ({ 1001: 'HCI brut', 1002: 'HCI UART (H4)', 1003: 'HCI BSCP', 1004: 'HCI série' } as any)[dl] ?? dl, paquets: n, appareils: [...devs].map(([a, nm]) => `${a} ${nm}`.trim()), resume: cnt, liste: out };
}
/** snoop (Solaris) → pcap, pour réutiliser l'analyse réseau. */
export function snoopToPcap(b: Buffer): Buffer { const LT: Record<number, number> = { 4: 1, 0: 6, 1: 6, 2: 6, 8: 10 }, out: Buffer[] = [Buffer.alloc(24)]; out[0].writeUInt32LE(0xa1b2c3d4, 0); out[0].writeUInt16LE(2, 4); out[0].writeUInt16LE(4, 6); out[0].writeUInt32LE(262144, 16); out[0].writeUInt32LE(LT[b.readUInt32BE(12)] ?? 1, 20); for (let p = 16; p + 24 <= b.length;) { const orig = b.readUInt32BE(p), incl = b.readUInt32BE(p + 4), rec = b.readUInt32BE(p + 8), h = Buffer.alloc(16); if (rec < 24 || p + rec > b.length + 3) break; h.writeUInt32LE(b.readUInt32BE(p + 16), 0); h.writeUInt32LE(b.readUInt32BE(p + 20), 4); h.writeUInt32LE(incl, 8); h.writeUInt32LE(orig, 12); out.push(h, b.subarray(p + 24, p + 24 + incl)); p += rec; } return Buffer.concat(out); }
/** Capture Network Monitor (NetMon 2.x) → pcap. */
export function netmonToPcap(b: Buffer): Buffer { const mac = b.readUInt16LE(6), ft = b.readUInt32LE(24), fl = b.readUInt32LE(28), t0 = Date.UTC(b.readUInt16LE(8), b.readUInt16LE(10) - 1, b.readUInt16LE(14), b.readUInt16LE(16), b.readUInt16LE(18), b.readUInt16LE(20), b.readUInt16LE(22)), out: Buffer[] = [Buffer.alloc(24)]; out[0].writeUInt32LE(0xa1b2c3d4, 0); out[0].writeUInt16LE(2, 4); out[0].writeUInt16LE(4, 6); out[0].writeUInt32LE(262144, 16); out[0].writeUInt32LE(mac === 1 ? 1 : mac === 6 ? 105 : 1, 20); for (let i = 0; i + 4 <= fl; i += 4) { const o = b.readUInt32LE(ft + i); if (o + 16 > b.length) break; const us = Number(b.readBigUInt64LE(o)), orig = b.readUInt32LE(o + 8), n = b.readUInt32LE(o + 12), h = Buffer.alloc(16), t = t0 * 1000 + us; h.writeUInt32LE(Math.floor(t / 1e6), 0); h.writeUInt32LE(Math.floor(t % 1e6), 4); h.writeUInt32LE(n, 8); h.writeUInt32LE(orig, 12); out.push(h, b.subarray(o + 16, o + 16 + n)); } return Buffer.concat(out); }

// ---------- Android ----------
export function vbmeta(b: Buffer): any {
  let p = 0, footer: any;
  if (L(b, 0, 4) !== 'AVB0') { const f = b.length - 64; if (L(b, f, 4) === 'AVBf') { p = Number(b.readBigUInt64BE(f + 20)); footer = { taille_origine: Number(b.readBigUInt64BE(f + 12)), position_vbmeta: p }; } else throw new Error('vbmeta attendu'); }
  const u32 = (o: number) => b.readUInt32BE(p + o), u64 = (o: number) => Number(b.readBigUInt64BE(p + o)), AL = ['aucun', 'SHA256_RSA2048', 'SHA256_RSA4096', 'SHA256_RSA8192', 'SHA512_RSA2048', 'SHA512_RSA4096', 'SHA512_RSA8192', 'MLDSA65', 'MLDSA87'], auth = u64(12), keyOff = u64(64), keyLen = u64(72), dOff = u64(96), dLen = u64(104), aux = p + 256 + auth, fl = u32(120), out: any[] = [];
  const key = keyLen ? b.subarray(aux + keyOff, aux + keyOff + keyLen) : null;
  for (let q = aux + dOff, e = q + dLen; q + 16 <= e;) {
    const t = Number(b.readBigUInt64BE(q)), n = Number(b.readBigUInt64BE(q + 8)), d = q + 16;
    if (t === 0) { const kl = Number(b.readBigUInt64BE(d)), vl = Number(b.readBigUInt64BE(d + 8)); out.push({ genre: 'propriété', nom: L(b, d + 16, kl), valeur: L(b, d + 17 + kl, vl).slice(0, 200) }); }
    else if (t === 1) { const nl = b.readUInt32BE(d + 88), sl = b.readUInt32BE(d + 92), rl = b.readUInt32BE(d + 96), s = d + 164; out.push({ genre: 'arbre de hachage', nom: L(b, s, nl), algorithme: clean(L(b, d + 56, 32)), image: Number(b.readBigUInt64BE(d + 4)), bloc: b.readUInt32BE(d + 28), sel: b.toString('hex', s + nl, s + nl + sl), racine: b.toString('hex', s + nl + sl, s + nl + sl + rl) }); }
    else if (t === 2) { const nl = b.readUInt32BE(d + 40), sl = b.readUInt32BE(d + 44), hl = b.readUInt32BE(d + 48), s = d + 116; out.push({ genre: 'hachage', nom: L(b, s, nl), algorithme: clean(L(b, d + 8, 32)), image: Number(b.readBigUInt64BE(d)), sel: b.toString('hex', s + nl, s + nl + sl), empreinte: b.toString('hex', s + nl + sl, s + nl + sl + hl) }); }
    else if (t === 3) { const cl = b.readUInt32BE(d + 4); out.push({ genre: 'ligne de commande noyau', valeur: L(b, d + 8, cl) }); }
    else if (t === 4) { const nl = b.readUInt32BE(d + 4), kl = b.readUInt32BE(d + 8), s = d + 76; out.push({ genre: 'partition chaînée', nom: L(b, s, nl), emplacement_retour: b.readUInt32BE(d), cle_sha1: createHash('sha1').update(b.subarray(s + nl, s + nl + kl)).digest('hex') }); }
    q = d + n;
  }
  return { format: `vbmeta Android ${u32(4)}.${u32(8)}`, ...(footer ?? {}), algorithme: AL[u32(28)] ?? u32(28), index_retour: u64(112), etat: `${fl & 1 ? 'hachages désactivés ' : ''}${fl & 2 ? 'vérification désactivée' : ''}`.trim() || 'vérification active', produit_par: clean(L(b, p + 128, 48)), cle_publique_sha1: key ? createHash('sha1').update(key).digest('hex') : 'aucune', cle_bits: key ? key.readUInt32BE(0) : undefined, descripteurs: out };
}

// ---------- Clés et contenus chiffrés : en-têtes seulement ----------
const ssh = (d: Buffer): { type: string; fields: Buffer[] } => { const f: Buffer[] = []; for (let p = 0; p + 4 <= d.length;) { const n = d.readUInt32BE(p); if (p + 4 + n > d.length) break; f.push(d.subarray(p + 4, p + 4 + n)); p += 4 + n; } return { type: f[0]?.toString() ?? '', fields: f }; };
const sshDesc = (d: Buffer): any => { const s = ssh(d), bits = (x?: Buffer) => (x ? (x.length - (x[0] === 0 ? 1 : 0)) * 8 : undefined); return { type: s.type, bits: /rsa/.test(s.type) ? bits(s.fields[2]) : /dss/.test(s.type) ? bits(s.fields[1]) : /ed25519/.test(s.type) ? 256 : /nistp(\d+)/.exec(s.type)?.[1], empreinte: 'SHA256:' + createHash('sha256').update(d).digest('base64').replace(/=+$/, ''), md5: createHash('md5').update(d).digest('hex').replace(/(..)(?!$)/g, '$1:') }; };
export function keyFile(b: Buffer, type: string): any | null {
  const t = b.toString('utf8');
  switch (type) {
    case 'sshpub': return t.split(/\r?\n/).filter((l) => /^(ssh-|ecdsa-|sk-)/.test(l)).map((l) => { const [, k, ...c] = l.split(' '); return { ...sshDesc(Buffer.from(k ?? '', 'base64')), commentaire: c.join(' ') }; });
    case 'sshkey': { const d = L(b, 0, 14) === 'openssh-key-v1' ? b : Buffer.from(t.replace(/-----[^-]+-----|\s/g, ''), 'base64'); let p = 15; const str = () => { const n = d.readUInt32BE(p), v = d.subarray(p + 4, p + 4 + n); p += 4 + n; return v; }; const cipher = str().toString(), kdf = str().toString(), opt = str(), n = d.readUInt32BE(p); p += 4; const keys = Array.from({ length: Math.min(n, 16) }, () => sshDesc(Buffer.from(str()))); return { format: 'Clé privée OpenSSH', chiffrement: cipher, derivation: kdf, tours: opt.length >= 4 ? opt.readUInt32BE(opt.length - 4) : undefined, protegee: cipher === 'none' ? 'non' : 'oui', cles: keys }; }
    case 'ppk': { const g = (k: string) => t.match(new RegExp(`^${k}: (.*)$`, 'm'))?.[1]?.trim(), n = Number(g('Public-Lines') ?? 0), ls = t.split(/\r?\n/), i = ls.findIndex((l) => l.startsWith('Public-Lines')), pub = Buffer.from(ls.slice(i + 1, i + 1 + n).join(''), 'base64'); return { format: `PuTTY v${t.match(/File-(\d)/)?.[1]}`, ...sshDesc(pub), commentaire: g('Comment'), chiffrement: g('Encryption'), protegee: g('Encryption') === 'none' ? 'non' : 'oui', derivation: g('Key-Derivation'), memoire_kio: g('Argon2-Memory'), passes: g('Argon2-Passes') }; }
    case 'jks': case 'jceks': { const n = b.readUInt32BE(8), out: any[] = []; let p = 12; const ver = b.readUInt32BE(4), utf = () => { const l = b.readUInt16BE(p), v = b.toString('utf8', p + 2, p + 2 + l); p += 2 + l; return v; }, cert = () => { const ty = ver === 2 ? utf() : 'X.509', l = b.readUInt32BE(p), d = b.subarray(p + 4, p + 4 + l); p += 4 + l; return `${ty} ${createHash('sha256').update(d).digest('hex')}`; }; for (let i = 0; i < Math.min(n, 10000); i++) { const tag = b.readUInt32BE(p); p += 4; const alias = utf(), date = iso(Number(b.readBigUInt64BE(p))); p += 8; if (tag === 1) { const l = b.readUInt32BE(p); p += 4 + l; const c = b.readUInt32BE(p); p += 4; out.push({ alias, genre: 'clé privée', date, octets: l, certificats: Array.from({ length: c }, cert) }); } else if (tag === 2) out.push({ alias, genre: 'certificat de confiance', date, certificats: [cert()] }); else { out.push({ alias, genre: 'clé secrète (non lue)', date }); break; } } return { format: type === 'jks' ? 'Magasin de clés Java (JKS)' : 'Magasin de clés JCEKS', version: ver, entrees: n, liste: out }; }
    case 'kdbx': { const out: any = { format: `KeePass ${b.readUInt16LE(10)}.${b.readUInt16LE(8)}`, champs: {} }, v4 = b.readUInt16LE(10) >= 4, C: Record<string, string> = { '31c1f2e6bf714350be5805216afc5aff': 'AES-256', 'd6038a2b8b6f4cb5a524339a31dbb59a': 'ChaCha20', 'ad68f29f576f4bb9a36ad47af965346c': 'Twofish' }; for (let p = 12; p + 3 <= b.length;) { const id = b[p], n = v4 ? b.readUInt32LE(p + 1) : b.readUInt16LE(p + 1), d = b.subarray(p + (v4 ? 5 : 3), p + (v4 ? 5 : 3) + n); if (id === 2) out.chiffrement = C[d.toString('hex')] ?? d.toString('hex'); else if (id === 3) out.compression = d.readUInt32LE(0) ? 'gzip' : 'aucune'; else if (id === 6) out.tours = Number(d.readBigUInt64LE(0)); else if (id === 11) { let q = 2; const kd: any = {}; while (q < d.length && d[q]) { const ty = d[q], kl = d.readUInt32LE(q + 1), k = L(d, q + 5, kl), vl = d.readUInt32LE(q + 5 + kl), v = d.subarray(q + 9 + kl, q + 9 + kl + vl); kd[k] = ty === 4 || ty === 12 ? v.readUInt32LE(0) : ty === 5 || ty === 13 ? Number(v.readBigUInt64LE(0)) : ty === 0x42 ? v.toString('hex') : v.toString(); q += 9 + kl + vl; } out.derivation = ({ ef636ddf8c29444b91f7a9a403e30a0c: 'Argon2d', '9e298b1956db4773b23dfc3ec6f0a1e6': 'Argon2id', c9d9f39a628a4460bf740d08c18a4fea: 'AES-KDF' } as any)[kd.$UUID] ?? kd.$UUID; Object.assign(out, { memoire_octets: kd.M, iterations: kd.I ?? kd.R, parallelisme: kd.P }); } p += (v4 ? 5 : 3) + n; if (!id) break; } delete out.champs; return out; }
    case 'kdb': return { format: 'KeePass 1', chiffrement: b.readUInt32LE(8) & 2 ? 'AES-256' : 'Twofish', version: hex(b.readUInt32LE(12)), groupes: b.readUInt32LE(48), entrees: b.readUInt32LE(52), tours: b.readUInt32LE(120) };
    case 'luks': { const v = b.readUInt16BE(6); if (v === 1) return { format: 'LUKS 1', chiffrement: `${clean(L(b, 8, 32))}-${clean(L(b, 40, 32))}`, empreinte: clean(L(b, 72, 32)), donnees_a: b.readUInt32BE(104) * 512, cle_bits: b.readUInt32BE(108) * 8, iterations: b.readUInt32BE(164), uuid: clean(L(b, 168, 40)), emplacements: Array.from({ length: 8 }, (_, i) => ({ n: i, etat: b.readUInt32BE(208 + i * 48) === 0x00ac71f3 ? 'actif' : 'libre', iterations: b.readUInt32BE(212 + i * 48) })) }; const n = Number(b.readBigUInt64BE(8)), j = JSON.parse(clean(b.toString('utf8', 4096, Math.min(b.length, n)))); return { format: 'LUKS 2', etiquette: clean(L(b, 24, 48)), uuid: clean(L(b, 168, 40)), sequence: Number(b.readBigUInt64BE(16)), segments: Object.values<any>(j.segments ?? {}).map((s) => ({ type: s.type, position: s.offset, chiffrement: s.encryption, secteur: s.sector_size, integrite: s.integrity?.type })), emplacements: Object.entries<any>(j.keyslots ?? {}).map(([k, s]) => ({ n: k, cle_bits: s.key_size * 8, derivation: s.kdf?.type, memoire_kio: s.kdf?.memory, temps: s.kdf?.time ?? s.kdf?.iterations, zone: s.area?.encryption })), jetons: Object.values<any>(j.tokens ?? {}).map((x) => x.type) }; }
    case 'bitlocker': { const o = [176, 184, 192].map((x) => Number(b.readBigUInt64LE(x))), m = o.find((x) => x > 0 && x + 112 < b.length && L(b, x, 8) === '-FVE-FS-'), P: Record<number, string> = { 0: 'clé en clair', 0x100: 'TPM', 0x200: 'clé de démarrage', 0x500: 'TPM + PIN', 0x800: 'mot de passe de récupération', 0x2000: 'mot de passe' }, out: any = { format: 'BitLocker', positions: o.map((x) => '0x' + x.toString(16)) }; if (m !== undefined) { const h = m + 64, n = b.readUInt32LE(h); out.identifiant = new Bin(b).guid(h + 16); out.chiffrement = ({ 0x8000: 'AES-CBC 128 + diffuseur', 0x8001: 'AES-CBC 256 + diffuseur', 0x8002: 'AES-CBC 128', 0x8003: 'AES-CBC 256', 0x8004: 'AES-XTS 128', 0x8005: 'AES-XTS 256' } as any)[b.readUInt16LE(h + 36)] ?? hex(b.readUInt16LE(h + 36)); out.cree = iso(Number(b.readBigUInt64LE(h + 40)) / 10000 - 11644473600000); out.protecteurs = []; for (let p = h + 48; p + 8 <= h + n;) { const z = b.readUInt16LE(p), ty = b.readUInt16LE(p + 4); if (z < 8) break; if (b.readUInt16LE(p + 2) === 2 && ty === 8) out.protecteurs.push(P[b.readUInt16LE(p + 34)] ?? hex(b.readUInt16LE(p + 34))); else if (b.readUInt16LE(p + 2) === 7) out.description = b.toString('utf16le', p + 8, p + z).replace(/\0+$/, ''); p += z; } } return out; }
    case 'age': return { format: 'age', destinataires: [...t.matchAll(/^-> (\S+)(.*)$/gm)].map((m) => `${m[1]}${m[1] === 'scrypt' ? ` (facteur 2^${m[2].trim().split(' ')[1]})` : ''}`) };
    case 'openssl': return { format: 'OpenSSL enc', sel: b.toString('hex', 8, 16), octets_chiffres: b.length - 16, bloc_16: (b.length - 16) % 16 === 0 ? 'oui (compatible AES-CBC)' : 'non (mode flux)' };
    case 'pgp': return pgp(b);
    case 'keychain': { const s = b.readUInt32BE(12), n = b.readUInt32BE(s + 4); return { format: 'Trousseau macOS', version: hex(b.readUInt32BE(4)), tables: Array.from({ length: Math.min(n, 64) }, (_, i) => { const q = s + b.readUInt32BE(s + 8 + i * 4), id = b.readUInt32BE(q + 4); return { table: ({ 0x80000000: 'mots de passe génériques', 0x80000001: 'mots de passe internet', 0x80000002: 'AppleShare', 0x80001000: 'certificats', 15: 'clés publiques', 16: 'clés privées', 17: 'clés symétriques' } as any)[id] ?? hex(id), enregistrements: b.readUInt32BE(q + 8) }; }).filter((x) => x.enregistrements), remarque: 'comptage seulement : les secrets ne sont ni lus ni déchiffrés' }; }
    case 'ooxmlenc': return null;
  }
  return null;
}
function pgp(raw: Buffer): any {
  let b = raw;
  const t = raw.toString('latin1');
  if (/^-----BEGIN PGP/.test(t)) { const m = t.match(/-----BEGIN PGP ([A-Z ]+)-----[\s\S]*?\r?\n\r?\n([\s\S]*?)\r?\n=?[A-Za-z0-9+/]{0,5}\r?\n?-----END/); b = Buffer.from((m?.[2] ?? '').replace(/\s/g, ''), 'base64'); }
  const T: Record<number, string> = { 1: 'clé de session chiffrée', 2: 'signature', 3: 'clé de session (mot de passe)', 4: 'signature à la volée', 5: 'clé secrète', 6: 'clé publique', 7: 'sous-clé secrète', 8: 'données compressées', 9: 'données chiffrées', 11: 'données littérales', 13: 'identité', 14: 'sous-clé publique', 17: 'attribut', 18: 'données chiffrées (intégrité)', 19: 'contrôle', 20: 'données chiffrées (AEAD)' }, A: Record<number, string> = { 1: 'RSA', 2: 'RSA', 3: 'RSA', 16: 'ElGamal', 17: 'DSA', 18: 'ECDH', 19: 'ECDSA', 22: 'EdDSA', 25: 'X25519', 27: 'Ed25519' }, H: Record<number, string> = { 1: 'MD5', 2: 'SHA-1', 3: 'RIPEMD160', 8: 'SHA-256', 9: 'SHA-384', 10: 'SHA-512', 11: 'SHA-224' }, out: any[] = [];
  for (let p = 0; p < b.length && out.length < 2000;) {
    const c = b[p++]; if (!(c & 0x80)) break;
    let tag: number, n: number;
    if (c & 0x40) { tag = c & 63; const o = b[p++]; if (o < 192) n = o; else if (o < 224) n = ((o - 192) << 8) + b[p++] + 192; else if (o === 255) { n = b.readUInt32BE(p); p += 4; } else { n = 1 << (o & 31); } } else { tag = (c >> 2) & 15; const lt = c & 3; n = lt === 0 ? b[p] : lt === 1 ? b.readUInt16BE(p) : lt === 2 ? b.readUInt32BE(p) : b.length - p; p += lt === 3 ? 0 : 1 << lt; }
    const d = b.subarray(p, p + n), o: any = { paquet: T[tag] ?? `type ${tag}`, octets: n };
    if ([5, 6, 7, 14].includes(tag) && d.length > 6) { const v = d[0]; o.version = v; o.cree = iso(d.readUInt32BE(1) * 1000); const al = v >= 4 ? d[5] : d[7]; o.algorithme = A[al] ?? al; if ([1, 2, 3, 16, 17].includes(al)) o.bits = d.readUInt16BE(v >= 6 ? 10 : v >= 4 ? 6 : 8); if (v === 4 && (tag === 6 || tag === 14)) { const h = Buffer.from([0x99, n >> 8, n & 255]); o.empreinte = createHash('sha1').update(h).update(d).digest('hex').toUpperCase(); } }
    else if (tag === 13) o.identite = d.toString('utf8'); else if (tag === 2 && d[0] === 4) { o.genre = hex(d[1]); o.algorithme = A[d[2]] ?? d[2]; o.empreinte = H[d[3]] ?? d[3]; } else if (tag === 1) { o.cle = d.toString('hex', 1, 9).toUpperCase(); o.algorithme = A[d[9]] ?? d[9]; } else if (tag === 3) o.chiffre = d[1]; else if (tag === 11) { const l = d[1]; o.nom = L(d, 2, l); }
    out.push(o);
    p += n;
  }
  return { format: 'OpenPGP', paquets: out };
}
