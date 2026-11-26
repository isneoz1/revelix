// Décodeur x86/x64 très rapide : longueur, flux de contrôle et références mémoire.
// Sert à parcourir des millions d'instructions ; l'affichage détaillé passe par iced-x86 ou SLEIGH.

export const FLOW = { SEQ: 0, JMP: 1, COND: 2, CALL: 3, RET: 4, JMPI: 5, CALLI: 6, STOP: 7, INT: 8 } as const;

export interface X86Insn {
  len: number; flow: number;
  /** Cible d'un saut/appel direct, en déplacement depuis le début de l'instruction (sinon NaN). */
  target: number;
  /** Référence mémoire : 0 aucune, 1 relative à RIP (disp depuis le début), 2 absolue, 3 table indexée (disp32 + index). */
  mem: number; disp: number;
  /** Immédiat (taille 4 ou 8) susceptible d'être une adresse. */
  imm: number; immSize: number;
  op: number; map: number; modrm: number; rex: number;
  /** L'opérande mémoire est écrit. */
  write: boolean; lea: boolean;
}
export const newInsn = (): X86Insn => ({ len: 0, flow: 0, target: NaN, mem: 0, disp: 0, imm: 0, immSize: 0, op: 0, map: 0, modrm: 0, rex: 0, write: false, lea: false });

// Drapeaux : 1 = ModRM, 2 = imm8, 4 = imm16, 8 = immZ (16/32), 16 = immV (jusqu'à 64), 32 = moffs, 64 = rel8, 128 = relZ, 256 = invalide en 64 bits, 512 = pointeur lointain
const T1 = new Uint16Array(256);
for (let i = 0; i < 0x40; i += 8) { T1[i] = T1[i + 1] = T1[i + 2] = T1[i + 3] = 1; T1[i + 4] = 2; T1[i + 5] = 8; T1[i + 6] = T1[i + 7] = 256; }
for (const i of [0x60, 0x61, 0x82, 0x9a, 0xce, 0xd4, 0xd5, 0xd6, 0xea]) T1[i] |= 256;
T1[0x62] = 1; T1[0x63] = 1; T1[0x68] = 8; T1[0x69] = 1 | 8; T1[0x6a] = 2; T1[0x6b] = 1 | 2;
for (let i = 0x70; i < 0x80; i++) T1[i] = 64;
T1[0x80] = 1 | 2; T1[0x81] = 1 | 8; T1[0x82] |= 1 | 2; T1[0x83] = 1 | 2;
for (let i = 0x84; i < 0x90; i++) T1[i] = 1;
T1[0x9a] |= 512; T1[0xea] |= 512;
for (let i = 0xa0; i < 0xa4; i++) T1[i] = 32;
T1[0xa8] = 2; T1[0xa9] = 8;
for (let i = 0xb0; i < 0xb8; i++) T1[i] = 2;
for (let i = 0xb8; i < 0xc0; i++) T1[i] = 16;
T1[0xc0] = T1[0xc1] = 1 | 2; T1[0xc2] = 4; T1[0xc4] = T1[0xc5] = 1; T1[0xc6] = 1 | 2; T1[0xc7] = 1 | 8; T1[0xc8] = 4 | 2; T1[0xca] = 4; T1[0xcd] = 2;
for (let i = 0xd0; i < 0xd4; i++) T1[i] = 1;
T1[0xd4] |= 2; T1[0xd5] |= 2;
for (let i = 0xd8; i < 0xe0; i++) T1[i] = 1;
for (let i = 0xe0; i < 0xe4; i++) T1[i] = 64;
for (let i = 0xe4; i < 0xe8; i++) T1[i] = 2;
T1[0xe8] = T1[0xe9] = 128; T1[0xeb] = 64;
T1[0xf6] = T1[0xf7] = 1; T1[0xfe] = T1[0xff] = 1;
const T2 = new Uint16Array(256).fill(1);
for (const i of [0x05, 0x06, 0x07, 0x08, 0x09, 0x0b, 0x0e, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x77, 0xa0, 0xa1, 0xa2, 0xa8, 0xa9, 0xaa]) T2[i] = 0;
for (let i = 0xc8; i < 0xd0; i++) T2[i] = 0;
for (let i = 0x80; i < 0x90; i++) T2[i] = 128;
for (const i of [0x0f, 0x70, 0x71, 0x72, 0x73, 0xa4, 0xac, 0xba, 0xc2, 0xc4, 0xc5, 0xc6]) T2[i] = 1 | 2;
for (const i of [0x04, 0x0a, 0x0c, 0x24, 0x25, 0x26, 0x27, 0x36, 0x39, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0xa6, 0xa7]) T2[i] = 0x8000;

/** Décode à `p`. Renvoie false si l'octet n'est pas une instruction valide ou si le tampon est trop court. */
export function decodeX86(b: Uint8Array, p: number, bits: number, o: X86Insn): boolean {
  const start = p, end = Math.min(b.length, p + 15);
  let op66 = false, a67 = false, rex = 0;
  o.flow = 0; o.target = NaN; o.mem = 0; o.immSize = 0; o.write = false; o.lea = false; o.modrm = -1; o.map = 0;
  let c = 0;
  for (;;) {
    if (p >= end) return false;
    c = b[p++];
    if (c === 0x66) { op66 = true; rex = 0; }
    else if (c === 0x67) { a67 = true; rex = 0; }
    else if (c === 0xf0 || c === 0xf2 || c === 0xf3 || c === 0x2e || c === 0x36 || c === 0x3e || c === 0x26 || c === 0x64 || c === 0x65) rex = 0;
    else if (bits === 64 && c >= 0x40 && c <= 0x4f) rex = c;
    else break;
  }
  o.rex = rex;
  const opsz = bits === 16 ? (op66 ? 4 : 2) : op66 && !(rex & 8) ? 2 : 4;
  const asz = bits === 64 ? (a67 ? 4 : 8) : bits === 32 ? (a67 ? 2 : 4) : a67 ? 4 : 2;
  let f: number, map = 0;
  if (c === 0x0f) {
    if (p >= end) return false;
    c = b[p++];
    if (c === 0x38) { if (p >= end) return false; c = b[p++]; map = 2; f = 1; }
    else if (c === 0x3a) { if (p >= end) return false; c = b[p++]; map = 3; f = 3; }
    else { map = 1; f = T2[c]; if (f & 0x8000) return false; }
  } else if ((c === 0xc4 || c === 0xc5) && (bits === 64 || (p < end && b[p] >= 0xc0))) {
    let m = 1;
    if (c === 0xc5) p++; else { m = b[p] & 0x1f; p += 2; }
    if (p >= end || m < 1 || m > 3) return false;
    c = b[p++]; map = 4 + m;
    f = m === 1 && c === 0x77 ? 0 : 1 | (m === 3 || (m === 1 && (c === 0x70 || c === 0x71 || c === 0x72 || c === 0x73 || c === 0xc2 || c === 0xc4 || c === 0xc5 || c === 0xc6)) ? 2 : 0);
  } else if (c === 0x62 && (bits === 64 || (p < end && b[p] >= 0xc0))) {
    const m = b[p] & 7;
    p += 3;
    if (p >= end || !m) return false;
    c = b[p++]; map = 8 + m;
    f = 1 | (m === 3 || (m === 1 && (c === 0x70 || c === 0x71 || c === 0x72 || c === 0x73 || c === 0xc2 || c === 0xc4 || c === 0xc5 || c === 0xc6)) ? 2 : 0);
  } else if (c === 0x8f && p < end && (b[p] & 0x1f) >= 8 && (b[p] & 0x38) !== 0) {
    const m = b[p] & 0x1f;
    if (m > 10) return false;
    p += 2;
    if (p >= end) return false;
    c = b[p++]; map = 16 + m;
    f = m === 8 ? 3 : m === 9 ? 1 : 1 | 8;
  } else {
    f = T1[c];
    if (f & 256 && bits === 64) return false;
  }
  o.op = c; o.map = map;
  let modrm = -1, isMem = false, memKind = 0, memDisp = 0;
  if (f & 1) {
    if (p >= end) return false;
    modrm = b[p++];
    const mod = modrm >> 6, rm = modrm & 7;
    if (mod !== 3) {
      isMem = true;
      if (asz === 2) {
        if (mod === 0 && rm === 6) { if (p + 2 > end) return false; memKind = 2; memDisp = b[p] | (b[p + 1] << 8); p += 2; }
        else if (mod === 1) p += 1; else if (mod === 2) p += 2;
      } else {
        let baseless = false, idx = false;
        if (rm === 4) {
          if (p >= end) return false;
          const sib = b[p++];
          idx = ((sib >> 3) & 7) !== 4 || !!(rex & 2);
          if ((sib & 7) === 5 && mod === 0) baseless = true;
        } else if (rm === 5 && mod === 0) baseless = true;
        if (baseless || mod === 2) {
          if (p + 4 > end) return false;
          memDisp = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24);
          p += 4;
          if (baseless && rm === 5) memKind = bits === 64 ? 1 : 2;
          else if (baseless) memKind = idx ? 3 : 2;
          else memKind = 3;
        } else if (mod === 1) p += 1;
      }
    }
    o.modrm = modrm;
  }
  if (map === 0 && (c === 0xf6 || c === 0xf7) && ((modrm >> 3) & 7) < 2) f |= c === 0xf6 ? 2 : 8;
  // Immédiats
  if (f & 32) {
    if (asz === 8) { o.immSize = 8; if (p + 8 > end) return false; o.imm = u64(b, p); } else if (asz === 4) { if (p + 4 > end) return false; memKind = 2; memDisp = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24); }
    p += asz;
  }
  if (f & 4) p += 2;
  if (f & 2) p += 1;
  if (f & 8) {
    if (opsz === 2) p += 2;
    else { if (p + 4 > end) return false; o.imm = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0; o.immSize = 4; p += 4; }
  }
  if (f & 16) {
    if (rex & 8) { if (p + 8 > end) return false; o.imm = u64(b, p); o.immSize = 8; p += 8; }
    else if (opsz === 2) p += 2;
    else { if (p + 4 > end) return false; o.imm = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0; o.immSize = 4; p += 4; }
  }
  if (f & 512) p += opsz + 2;
  if (f & 64) {
    if (p >= end) return false;
    const r = (b[p] << 24) >> 24;
    p += 1;
    o.target = p - start + r;
    o.flow = c === 0xeb ? FLOW.JMP : FLOW.COND;
  } else if (f & 128) {
    if (opsz === 2 && bits !== 64) { if (p + 2 > end) return false; const r = ((b[p] | (b[p + 1] << 8)) << 16) >> 16; p += 2; o.target = p - start + r; }
    else { if (p + 4 > end) return false; const r = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24); p += 4; o.target = p - start + r; }
    o.flow = map === 1 ? FLOW.COND : c === 0xe8 ? FLOW.CALL : FLOW.JMP;
  } else if (map === 0) {
    switch (c) {
      case 0xc2: case 0xc3: case 0xca: case 0xcb: case 0xcf: o.flow = FLOW.RET; break;
      case 0xcc: case 0xf4: case 0xf1: o.flow = FLOW.STOP; break;
      case 0xcd: o.flow = b[p - 1] === 0x29 ? FLOW.STOP : FLOW.INT; break;
      case 0xea: o.flow = FLOW.STOP; break;
      case 0xff: {
        const r = (modrm >> 3) & 7;
        if (r === 2 || r === 3) o.flow = FLOW.CALLI; else if (r === 4 || r === 5) o.flow = FLOW.JMPI; else if (r === 7) return false;
        break;
      }
      case 0xfe: if (((modrm >> 3) & 7) > 1) return false; break;
      case 0x8d: if (!isMem) return false; o.lea = true; break;
    }
  } else if (map === 1) {
    if (c === 0x0b || c === 0xff || c === 0xb9) o.flow = FLOW.STOP;
    else if (c === 0x05 || c === 0x34) o.flow = FLOW.INT;
    else if (c === 0x07 || c === 0x35) o.flow = FLOW.RET;
  }
  if (p > end) return false;
  o.len = p - start;
  if (isMem || memKind) {
    if (memKind === 1) { o.mem = 1; o.disp = o.len + memDisp; } else if (memKind) { o.mem = memKind; o.disp = bits === 64 ? memDisp : memDisp >>> 0; }
    o.write = isWrite(map, c, modrm);
  }
  return true;
}
function isWrite(map: number, c: number, modrm: number): boolean {
  if (map === 0) {
    if (c < 0x40) return (c & 7) < 2 && (c & 0x38) !== 0x38;
    if (c === 0x88 || c === 0x89 || c === 0x8c || c === 0x8f || c === 0xc6 || c === 0xc7 || c === 0xa2 || c === 0xa3 || c === 0x86 || c === 0x87) return true;
    if (c >= 0x80 && c <= 0x83) return ((modrm >> 3) & 7) !== 7;
    if (c === 0xfe || c === 0xff) return ((modrm >> 3) & 7) < 2;
    if (c === 0xf6 || c === 0xf7) { const r = (modrm >> 3) & 7; return r === 2 || r === 3; }
    return c === 0xc0 || c === 0xc1 || (c >= 0xd0 && c <= 0xd3);
  }
  if (map === 1) return c === 0x11 || c === 0x29 || c === 0x7f || c === 0x7e || c === 0xd6 || (c >= 0x90 && c <= 0x9f) || c === 0xb0 || c === 0xb1 || c === 0xc0 || c === 0xc1 || c === 0x13 || c === 0x17 || c === 0x2b || c === 0xe7;
  if (map === 5 || map === 9) return c === 0x11 || c === 0x29 || c === 0x7f || c === 0x7e || c === 0xd6 || c === 0xe7;
  return false;
}
function u64(b: Uint8Array, p: number): number {
  const lo = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0, hi = (b[p + 4] | (b[p + 5] << 8) | (b[p + 6] << 16) | (b[p + 7] << 24)) >>> 0;
  return hi * 4294967296 + lo;
}

/** Octets de bourrage x86 (NOP multi-octets, int3, zéros) : longueur du bourrage à `p`. */
export function x86Padding(b: Uint8Array, p: number, end: number): number {
  const s = p;
  while (p < end) {
    const c = b[p];
    if (c === 0xcc || c === 0x90 || c === 0x00) { p++; continue; }
    if (c === 0x0f && b[p + 1] === 0x1f) { const m = b[p + 2]; p += m === 0x00 ? 3 : m === 0x40 ? 4 : m === 0x44 ? 5 : m === 0x80 ? 7 : m === 0x84 ? 8 : 3; continue; }
    if (c === 0x66) { let q = p; while (b[q] === 0x66 || b[q] === 0x2e) q++; if (b[q] === 0x90) { p = q + 1; continue; } if (b[q] === 0x0f && b[q + 1] === 0x1f) { p = q; continue; } break; }
    if (c === 0x8d && (b[p + 1] === 0x49 || b[p + 1] === 0x76) && b[p + 2] === 0) { p += 3; continue; }
    if (c === 0x8d && b[p + 1] === 0xb4 && b[p + 2] === 0x26) { p += 7; continue; }
    break;
  }
  return Math.min(p, end) - s;
}
/** Heuristique de prologue x86/x64. */
export function x86Prologue(b: Uint8Array, p: number, bits: number): boolean {
  const c = b[p], d = b[p + 1], e = b[p + 2], f = b[p + 3];
  if (c === 0xf3 && d === 0x0f && e === 0x1e && (f === 0xfa || f === 0xfb)) return true;
  if (c === 0x55 && ((d === 0x8b && e === 0xec) || (d === 0x89 && e === 0xe5))) return true;
  if (c === 0x8b && d === 0xff && e === 0x55) return true;
  if (bits === 64) {
    if (c === 0x55 && d === 0x48 && ((e === 0x89 && f === 0xe5) || (e === 0x8b && f === 0xec) || (e === 0x83 && f === 0xec) || (e === 0x81 && f === 0xec))) return true;
    if (c === 0x48 && ((d === 0x83 && e === 0xec) || (d === 0x81 && e === 0xec) || (d === 0x89 && (e === 0x5c || e === 0x4c || e === 0x54 || e === 0x74 || e === 0x7c) && f === 0x24) || (d === 0x8b && e === 0xc4))) return true;
    if (c === 0x4c && d === 0x8b && e === 0xdc) return true;
    if (c === 0x4c && d === 0x89 && (e === 0x44 || e === 0x4c) && f === 0x24) return true;
    if (c === 0x40 && d >= 0x53 && d <= 0x57) return true;
    if (c === 0x41 && d >= 0x54 && d <= 0x57 && (e === 0x41 || e === 0x55 || e === 0x53 || e === 0x48)) return true;
    if (c === 0x53 && d === 0x48 && (e === 0x83 || e === 0x81)) return true;
    return false;
  }
  return x86WeakPrologue(b, p);
}
/** Débuts de fonction 32 bits fréquents aussi au milieu d'une fonction ou dans des données. */
export function x86WeakPrologue(b: Uint8Array, p: number): boolean {
  const c = b[p], d = b[p + 1], e = b[p + 2];
  return (c === 0x83 && d === 0xec) || (c === 0x81 && d === 0xec) || (c === 0x55 && (d === 0x56 || d === 0x57 || d === 0x53)) || (c === 0x53 && d === 0x56) || (c === 0x56 && d === 0x57) || (c === 0x6a && e === 0x68);
}
