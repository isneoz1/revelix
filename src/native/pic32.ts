// x86 32 bits indépendant de la position (ELF i386 -fPIC, Mach-O i386, code chargé n'importe où).
// L'adresse courante est lue par « call suivant ; pop reg » ou par un get_pc_thunk (« mov reg, [esp] ; ret »),
// puis ajustée (add reg, imm) jusqu'à la base GOT. Ces valeurs sont suivies sur le graphe de la fonction
// (flot de données : une valeur n'est retenue à l'entrée d'un bloc que si tous les chemins l'apportent),
// et chaque accès [reg + déplacement] devient une référence vers l'adresse calculée.
import { decodeX86, newInsn, FLOW, type X86Insn } from './x86.ts';

/** Genres de référence produits (mêmes valeurs que XK dans analyze.ts). */
export const PIC_READ = 4, PIC_WRITE = 5, PIC_ADDR = 6;
export interface PicRef { at: number; to: number; kind: number; /** Appel ou saut indirect à travers l'emplacement lu. */ via?: 'call' | 'jump'; len: number }
export interface PicEnv {
  seg(a: number): { start: number; data: Uint8Array } | null | undefined;
  /** Registre posé par un appel à `t` (get_pc_thunk), sinon -1. */
  thunk(t: number): number;
}
interface Blk { start: number; end: number; succ: number[] }

const EAX = 1, ECX = 2, EDX = 4, EBX = 8, ESI = 0x40, EDI = 0x80, ALL = 0xff;
/** Opérations sur octets : les registres 4 à 7 y désignent ah, ch, dh, bh. */
const BYTE0 = new Uint8Array(256);
for (const c of [0x00, 0x02, 0x08, 0x0a, 0x10, 0x12, 0x18, 0x1a, 0x20, 0x22, 0x28, 0x2a, 0x30, 0x32, 0x38, 0x3a, 0x80, 0x82, 0x84, 0x86, 0x88, 0x8a, 0xc0, 0xc6, 0xd0, 0xd2, 0xf6, 0xfe]) BYTE0[c] = 1;
const i32 = (d: Uint8Array, q: number) => d[q] | (d[q + 1] << 8) | (d[q + 2] << 16) | (d[q + 3] << 24);

/** Champs ModRM/SIB d'une instruction déjà décodée (adressage 32 bits seulement). */
interface Ops { reg: number; mod: number; rm: number; base: number; index: number; disp: number; rep: boolean; p66: boolean }
function operands(d: Uint8Array, o: number, i: X86Insn, r: Ops): boolean {
  let q = o;
  r.rep = false; r.p66 = false; r.mod = 3; r.reg = r.rm = r.base = r.index = -1; r.disp = 0;
  for (;;) {
    const c = d[q];
    if (c === 0x67) return false; // adressage 16 bits : non suivi
    if (c === 0x66) r.p66 = true; else if (c === 0xf2 || c === 0xf3) r.rep = true; else if (!(c === 0xf0 || c === 0x2e || c === 0x36 || c === 0x3e || c === 0x26 || c === 0x64 || c === 0x65)) break;
    q++;
  }
  if (i.modrm < 0) return true;
  const m0 = i.map;
  q += m0 === 0 ? 1 : m0 === 1 ? 2 : m0 <= 3 ? 3 : d[q] === 0xc5 ? 3 : d[q] === 0xc4 ? 4 : d[q] === 0x62 ? 5 : 4;
  if (q >= d.length || d[q] !== i.modrm) return false;
  const m = d[q++];
  r.mod = m >> 6; r.reg = (m >> 3) & 7; r.rm = m & 7;
  if (r.mod === 3) return true;
  if (r.rm === 4) {
    const s = d[q++], x = (s >> 3) & 7, b = s & 7;
    r.index = x === 4 ? -1 : x;
    if (b === 5 && r.mod === 0) { r.base = -1; r.disp = i32(d, q); return true; }
    r.base = b;
  } else if (r.rm === 5 && r.mod === 0) { r.base = -1; r.disp = i32(d, q); return true; }
  else r.base = r.rm;
  if (r.mod === 1) r.disp = (d[q] << 24) >> 24; else if (r.mod === 2) r.disp = i32(d, q);
  return true;
}

/** Registres généraux (bit 0 = eax … bit 7 = edi) que l'instruction peut modifier ; prudent en cas de doute. */
function clobbers(i: X86Insn, r: Ops): number {
  const c = i.op, m3 = r.mod === 3 && r.rm >= 0;
  if (i.map === 0) {
    const byte = BYTE0[c] === 1, R = r.reg < 0 ? 0 : 1 << (byte ? r.reg & 3 : r.reg), M = m3 ? 1 << (byte ? r.rm & 3 : r.rm) : 0;
    if (c < 0x40) {
      const k = c & 7, cmp = (c & 0x38) === 0x38;
      if (k < 2) return cmp ? 0 : M;
      if (k < 4) return cmp ? 0 : R;
      if (k < 6) return cmp ? 0 : EAX;
      return c === 0x27 || c === 0x2f || c === 0x37 || c === 0x3f ? EAX : 0;
    }
    if (c < 0x50) return 1 << (c & 7);
    if (c < 0x58) return 0;
    if (c < 0x60) return 1 << (c & 7);
    if (c >= 0x70 && c <= 0x7f) return 0;
    if (c >= 0x91 && c <= 0x97) return EAX | (1 << (c & 7));
    if (c >= 0xb0 && c <= 0xb7) return 1 << (c & 3);
    if (c >= 0xb8 && c <= 0xbf) return 1 << (c & 7);
    if (c >= 0xd8 && c <= 0xde) return 0;
    switch (c) {
      case 0x60: case 0x62: case 0x68: case 0x6a: case 0x84: case 0x85: case 0x8e: case 0x90: case 0x9b: case 0x9c: case 0x9d: case 0x9e:
      case 0xa2: case 0xa3: case 0xa8: case 0xa9: case 0xe3: case 0xe6: case 0xe7: case 0xee: case 0xef: case 0xf4: case 0xf5:
      case 0xf8: case 0xf9: case 0xfa: case 0xfb: case 0xfc: case 0xfd: return 0;
      case 0x61: return ALL;
      case 0x63: case 0x88: case 0x89: case 0x8c: case 0x8f: case 0xc0: case 0xc1: case 0xc6: case 0xc7: case 0xd0: case 0xd1: case 0xd2: case 0xd3: return M;
      case 0x69: case 0x6b: case 0x8a: case 0x8b: case 0x8d: case 0xc4: case 0xc5: return R;
      case 0x86: case 0x87: return R | M;
      case 0x6c: case 0x6d: case 0x6e: case 0x6f: case 0xa4: case 0xa5: case 0xa6: case 0xa7: return ESI | EDI | ECX;
      case 0xaa: case 0xab: case 0xae: case 0xaf: return EDI | ECX;
      case 0xac: case 0xad: return EAX | ESI | ECX;
      case 0x98: case 0x9f: case 0xa0: case 0xa1: case 0xcd: case 0xd4: case 0xd5: case 0xd6: case 0xd7: case 0xe4: case 0xe5: case 0xec: case 0xed: return EAX;
      case 0x99: return EDX;
      case 0xc8: case 0xc9: return 1 << 5;
      case 0xe0: case 0xe1: case 0xe2: return ECX;
      case 0x80: case 0x81: case 0x82: case 0x83: return r.reg === 7 ? 0 : M;
      case 0xf6: case 0xf7: return r.reg < 2 ? 0 : r.reg < 4 ? M : c === 0xf6 ? EAX : EAX | EDX;
      case 0xfe: case 0xff: return r.reg < 2 ? M : 0;
      case 0xdf: return m3 && r.reg === 4 ? EAX : 0; // fnstsw ax
    }
    return ALL;
  }
  if (i.map === 1) {
    const R = r.reg < 0 ? 0 : 1 << r.reg, M = m3 ? 1 << r.rm : 0, Mb = m3 ? 1 << (r.rm & 3) : 0;
    if (c >= 0x40 && c <= 0x4f) return R;
    if (c >= 0x80 && c <= 0x8f) return 0;
    if (c >= 0x90 && c <= 0x9f) return Mb;
    if (c >= 0xc8 && c <= 0xcf) return 1 << (c & 7);
    switch (c) {
      case 0x00: case 0x20: case 0x21: case 0x78: case 0x7e: case 0xa4: case 0xa5: case 0xab: case 0xac: case 0xad: case 0xb3: case 0xbb: return M;
      case 0x01: return EAX | ECX | EDX | M;
      case 0x02: case 0x03: case 0x2c: case 0x2d: case 0x50: case 0xaf: case 0xb2: case 0xb4: case 0xb5: case 0xb6: case 0xb7: case 0xb8: case 0xbc: case 0xbd: case 0xbe: case 0xbf: case 0xc5: case 0xd7: return R;
      case 0x05: case 0x34: return EAX | ECX | EDX;
      case 0x31: case 0x32: case 0x33: return EAX | EDX;
      case 0xa2: return EAX | ECX | EDX | EBX;
      case 0xae: return m3 && r.rep ? M : 0;
      case 0xb0: return EAX | Mb;
      case 0xb1: return EAX | M;
      case 0xba: return r.reg === 4 ? 0 : M;
      case 0xc0: return (1 << (r.reg & 3)) | Mb;
      case 0xc1: return R | M;
      case 0xc7: return EAX | EDX | M;
      case 0x06: case 0x07: case 0x08: case 0x09: case 0x0b: case 0x0d: case 0x0e: case 0x22: case 0x23: case 0x30: case 0x77: case 0xa0: case 0xa1: case 0xa3: case 0xa8: case 0xa9: return 0;
    }
    if ((c >= 0x10 && c <= 0x1f) || (c >= 0x28 && c <= 0x2b) || c === 0x2e || c === 0x2f || (c >= 0x51 && c <= 0x7f) || (c >= 0xc2 && c <= 0xc6) || c >= 0xd0) return 0;
    return ALL;
  }
  if (i.map === 2) return c >= 0xf0 ? (r.reg < 0 ? 0 : 1 << r.reg) | (m3 ? 1 << r.rm : 0) : 0;
  if (i.map === 3) return c >= 0x14 && c <= 0x17 ? (m3 ? 1 << r.rm : 0) : c === 0x61 || c === 0x63 ? ECX : c === 0xf0 ? ALL : 0;
  if (i.map >= 16) return ALL; // XOP (TBM écrit des registres généraux)
  // VEX / EVEX : seules quelques instructions écrivent un registre général
  const m = (i.map - 4) & 3;
  if (m === 1) return c === 0x50 || c === 0x2c || c === 0x2d || c === 0x7e || c === 0xc5 || c === 0xd7 || c === 0x93 || c === 0x78 || c === 0x79 ? ALL : 0;
  if (m === 2) return c >= 0xf0 ? ALL : 0;
  return (c >= 0x14 && c <= 0x17) || c === 0x61 || c === 0x63 || c === 0xf0 ? ALL : 0;
}

/** État : 8 registres puis la valeur au sommet de la pile (adresse de retour d'un « call suivant »). */
const N = 9, TOS = 8;
const meet = (a: Float64Array, b: Float64Array): boolean => { let ch = false; for (let k = 0; k < N; k++) if (!Number.isNaN(a[k]) && a[k] !== b[k]) { a[k] = NaN; ch = true; } return ch; };

/**
 * Références [reg + déplacement] d'une fonction x86 32 bits dont un registre reçoit une adresse connue.
 * `init` : valeurs à l'entrée (ebx = GOT dans une entrée PLT), sinon tout est inconnu.
 */
export function pic32(env: PicEnv, blocks: Blk[], entry: number, init?: Float64Array): PicRef[] {
  const insn = newInsn(), ops: Ops = { reg: -1, mod: 3, rm: -1, base: -1, index: -1, disp: 0, rep: false, p66: false };
  let cs: { start: number; data: Uint8Array } | null | undefined = null;
  /** Effet d'une instruction sur l'état ; renvoie sa longueur (0 si illisible). */
  const run = (a: number, V: Float64Array, out?: PicRef[]): number => {
    if (!cs || a < cs.start || a >= cs.start + cs.data.length) { cs = env.seg(a); if (!cs) return 0; }
    const o = a - cs.start, d = cs.data;
    if (o < 0 || o >= d.length || !decodeX86(d, o, 32, insn)) return 0;
    const i = insn, len = i.len, next = (a + len) >>> 0, tos = V[TOS];
    V[TOS] = NaN;
    if (!operands(d, o, i, ops)) { if (i.flow === FLOW.CALL || i.flow === FLOW.CALLI) { V[0] = V[1] = V[2] = NaN; } else for (let k = 0; k < 8; k++) V[k] = NaN; return len; }
    // Référence mémoire par registre de base connu
    if (out && ops.mod !== 3 && ops.base >= 0 && ops.base !== 4 && !Number.isNaN(V[ops.base])) {
      const to = (V[ops.base] + ops.disp) >>> 0;
      const via = i.flow === FLOW.CALLI ? 'call' : i.flow === FLOW.JMPI ? 'jump' : undefined;
      out.push({ at: a, to, kind: i.lea ? PIC_ADDR : via ? PIC_READ : i.write ? PIC_WRITE : PIC_READ, len, ...(via && ops.index < 0 ? { via } : {}) });
    }
    if (i.flow === FLOW.CALL) {
      const t = (a + i.target) >>> 0;
      if (t === next) { V[TOS] = next; return len; } // call suivant : l'adresse de retour reste sur la pile
      const r = env.thunk(t);
      if (r >= 0 && r !== 4) { V[r] = next; return len; }
      V[0] = V[1] = V[2] = NaN;
      return len;
    }
    if (i.flow === FLOW.CALLI) { V[0] = V[1] = V[2] = NaN; return len; }
    if (i.flow !== FLOW.SEQ && i.flow !== FLOW.COND && i.flow !== FLOW.INT) return len;
    const c = i.op, map = i.map, m3 = ops.mod === 3;
    if (map === 0) {
      // pop reg / mov reg, [esp] juste après un « call suivant »
      if (c >= 0x58 && c <= 0x5f) { V[c & 7] = c === 0x5c ? NaN : tos; return len; }
      if (c === 0x8b && !ops.p66 && !m3 && ops.base === 4 && ops.index < 0 && ops.disp === 0 && !Number.isNaN(tos)) { V[ops.reg] = tos; V[TOS] = tos; return len; }
      // add/sub [esp], imm : ajustement de l'adresse de retour
      if ((c === 0x81 || c === 0x83) && !m3 && ops.base === 4 && ops.index < 0 && ops.disp === 0 && !Number.isNaN(tos) && (ops.reg === 0 || ops.reg === 5)) {
        const imm = c === 0x83 ? (d[o + len - 1] << 24) >> 24 : i.imm;
        V[TOS] = (tos + (ops.reg === 0 ? imm : -imm)) >>> 0;
        return len;
      }
      // add/sub reg, imm
      if ((c === 0x81 || c === 0x83) && m3 && !ops.p66 && (ops.reg === 0 || ops.reg === 5)) {
        const imm = c === 0x83 ? (d[o + len - 1] << 24) >> 24 : i.imm, v = V[ops.rm];
        V[ops.rm] = Number.isNaN(v) ? NaN : (v + (ops.reg === 0 ? imm : -imm)) >>> 0;
        return len;
      }
      if ((c === 0x05 || c === 0x2d) && !ops.p66) { const v = V[0]; V[0] = Number.isNaN(v) ? NaN : (v + (c === 0x05 ? i.imm : -i.imm)) >>> 0; return len; }
      // lea reg, [base + déplacement]
      if (c === 0x8d && !ops.p66) { const b = ops.base; V[ops.reg] = b >= 0 && b !== 4 && ops.index < 0 && !Number.isNaN(V[b]) ? (V[b] + ops.disp) >>> 0 : NaN; return len; }
      // copies entre registres
      if ((c === 0x89 || c === 0x8b) && m3 && !ops.p66) { if (c === 0x89) V[ops.rm] = V[ops.reg]; else V[ops.reg] = V[ops.rm]; return len; }
      if (c === 0x87 && m3 && !ops.p66) { const x = V[ops.reg]; V[ops.reg] = V[ops.rm]; V[ops.rm] = x; return len; }
      if (c >= 0x91 && c <= 0x97 && !ops.p66) { const x = V[0]; V[0] = V[c & 7]; V[c & 7] = x; return len; }
    }
    const w = clobbers(i, ops);
    if (w) for (let k = 0; k < 8; k++) if (w & (1 << k)) V[k] = NaN;
    return len;
  };
  // Ordre postfixe inverse depuis l'entrée : sans boucle, un seul passage suffit ; avec boucles, on recommence
  // jusqu'à ce que les états d'entrée ne bougent plus (une valeur ne peut que passer de connue à inconnue).
  const n = blocks.length, idx = new Map<number, number>();
  blocks.forEach((b, k) => idx.set(b.start, k));
  const e0 = idx.get(entry);
  if (e0 === undefined) return [];
  const seen = new Uint8Array(n), post: number[] = [], stack: [number, number][] = [[e0, 0]];
  seen[e0] = 1;
  while (stack.length) {
    const top = stack[stack.length - 1], b = blocks[top[0]];
    if (top[1] < b.succ.length) { const k = idx.get(b.succ[top[1]++]); if (k !== undefined && !seen[k]) { seen[k] = 1; stack.push([k, 0]); } }
    else { post.push(top[0]); stack.pop(); }
  }
  const rpo = post.reverse(), pos = new Int32Array(n).fill(-1);
  rpo.forEach((b, k) => { pos[b] = k; });
  const preds: number[][] = Array.from({ length: n }, () => []);
  let back = false;
  for (const b of rpo) for (const t of blocks[b].succ) { const k = idx.get(t); if (k !== undefined && pos[k] >= 0) { preds[k].push(b); if (pos[b] >= pos[k]) back = true; } }
  const entryState = init ? Float64Array.from(init) : new Float64Array(N).fill(NaN);
  if (entryState.length < N) return [];
  const ins: (Float64Array | null)[] = new Array(n).fill(null), outs: (Float64Array | null)[] = new Array(n).fill(null), V = new Float64Array(N);
  for (let round = 0; round < 12; round++) {
    const refs: PicRef[] = [];
    let changed = false;
    for (const b of rpo) {
      let have = false;
      if (b === e0) { V.set(entryState); have = true; }
      for (const q of preds[b]) { const o = outs[q]; if (!o) continue; if (!have) { V.set(o); have = true; } else for (let k = 0; k < N; k++) if (V[k] !== o[k]) V[k] = NaN; }
      if (!have) V.fill(NaN);
      const prev = ins[b];
      if (!prev) ins[b] = Float64Array.from(V);
      else { for (let k = 0; k < N; k++) if (prev[k] !== V[k] && !(Number.isNaN(prev[k]) && Number.isNaN(V[k]))) { changed = true; break; } prev.set(V); }
      const blk = blocks[b];
      for (let a = blk.start; a < blk.end;) { const m = run(a, V, refs); if (!m) { V.fill(NaN); break; } a += m; }
      const o = outs[b];
      if (o) o.set(V); else outs[b] = Float64Array.from(V);
    }
    if (!back || (round > 0 && !changed)) return refs;
  }
  // Pas de point fixe : les états seraient trop optimistes, rien n'est retenu
  return [];
}

/** get_pc_thunk : « mov reg, [esp] ; ret » ; renvoie le registre posé, ou -1. */
export function pcThunkReg(d: Uint8Array | null | undefined): number {
  if (!d || d.length < 4) return -1;
  if (d[0] === 0x8b && (d[1] & 0xc7) === 0x04 && d[2] === 0x24 && d[3] === 0xc3) return (d[1] >> 3) & 7;
  return -1;
}
