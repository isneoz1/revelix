// En-têtes de ressources graphiques et multimédias, lus sans décoder leur contenu : textures DDS (dont DX10), KTX 1.1
// et KTX2, modèles glTF binaires (GLB), vidéos Bink 1 et Bink 2, caches de pipelines Vulkan. Chaque format donne ses
// faits d'en-tête et ses régions déclarées (extractibles par unpack) ; une région qui sort du fichier n'est pas listée,
// jamais rognée, et le désaccord est dit (cohérent, tronqué, octets en trop).
import { hex } from '../util/bin.ts';

export interface Region { path: string; off: number; size: number }
export interface AssetInfo { info: any; regions: Region[]; anomalies: string[] }
const L = (b: Buffer, o: number, n: number) => b.toString('latin1', o, Math.min(b.length, o + n));
const align4 = (n: number) => (n + 3) & ~3;

/** Région déclarée : gardée si elle tient dans le fichier, sinon dite. */
function keep(regions: Region[], anomalies: string[], b: Buffer, path: string, off: number, size: number): void {
  if (off + size > b.length) { anomalies.push(`région ${path} (${hex(off)} + ${size}) au-delà de la fin du fichier (${b.length} octets) : non listée`); return; }
  regions.push({ path, off, size });
}
/** Accord entre les régions et le fichier : octets après la dernière région, ou région manquante. */
function extent(b: Buffer, regions: Region[], anomalies: string[], declaredEnd?: number): string {
  const end = Math.max(declaredEnd ?? 0, ...regions.map((r) => r.off + r.size));
  if (anomalies.some((a) => /au-delà de la fin du fichier|tronqu/.test(a))) return 'tronqué';
  if (b.length > end) { anomalies.push(`${b.length - end} octet(s) après la dernière région déclarée`); return 'octets en trop'; }
  return 'cohérent';
}

// ---------- DDS ----------
const DXGI_NAMES = 'UNKNOWN R32G32B32A32_TYPELESS R32G32B32A32_FLOAT R32G32B32A32_UINT R32G32B32A32_SINT R32G32B32_TYPELESS R32G32B32_FLOAT R32G32B32_UINT R32G32B32_SINT R16G16B16A16_TYPELESS R16G16B16A16_FLOAT R16G16B16A16_UNORM R16G16B16A16_UINT R16G16B16A16_SNORM R16G16B16A16_SINT R32G32_TYPELESS R32G32_FLOAT R32G32_UINT R32G32_SINT R32G8X24_TYPELESS D32_FLOAT_S8X24_UINT R32_FLOAT_X8X24_TYPELESS X32_TYPELESS_G8X24_UINT R10G10B10A2_TYPELESS R10G10B10A2_UNORM R10G10B10A2_UINT R11G11B10_FLOAT R8G8B8A8_TYPELESS R8G8B8A8_UNORM R8G8B8A8_UNORM_SRGB R8G8B8A8_UINT R8G8B8A8_SNORM R8G8B8A8_SINT R16G16_TYPELESS R16G16_FLOAT R16G16_UNORM R16G16_UINT R16G16_SNORM R16G16_SINT R32_TYPELESS D32_FLOAT R32_FLOAT R32_UINT R32_SINT R24G8_TYPELESS D24_UNORM_S8_UINT R24_UNORM_X8_TYPELESS X24_TYPELESS_G8_UINT R8G8_TYPELESS R8G8_UNORM R8G8_UINT R8G8_SNORM R8G8_SINT R16_TYPELESS R16_FLOAT D16_UNORM R16_UNORM R16_UINT R16_SNORM R16_SINT R8_TYPELESS R8_UNORM R8_UINT R8_SNORM R8_SINT A8_UNORM R1_UNORM R9G9B9E5_SHAREDEXP R8G8_B8G8_UNORM G8R8_G8B8_UNORM BC1_TYPELESS BC1_UNORM BC1_UNORM_SRGB BC2_TYPELESS BC2_UNORM BC2_UNORM_SRGB BC3_TYPELESS BC3_UNORM BC3_UNORM_SRGB BC4_TYPELESS BC4_UNORM BC4_SNORM BC5_TYPELESS BC5_UNORM BC5_SNORM B5G6R5_UNORM B5G5R5A1_UNORM B8G8R8A8_UNORM B8G8R8X8_UNORM R10G10B10_XR_BIAS_A2_UNORM B8G8R8A8_TYPELESS B8G8R8A8_UNORM_SRGB B8G8R8X8_TYPELESS B8G8R8X8_UNORM_SRGB BC6H_TYPELESS BC6H_UF16 BC6H_SF16 BC7_TYPELESS BC7_UNORM BC7_UNORM_SRGB AYUV Y410 Y416 NV12 P010 P016 420_OPAQUE YUY2 Y210 Y216 NV11 AI44 IA44 P8 A8P8 B4G4R4A4_UNORM'.split(' ');
export const dxgiName = (n: number) => DXGI_NAMES[n] ?? ({ 130: 'P208', 131: 'V208', 132: 'V408', 189: 'SAMPLER_FEEDBACK_MIN_MIP_OPAQUE', 190: 'SAMPLER_FEEDBACK_MIP_REGION_USED_OPAQUE', 191: 'A4B4G4R4_UNORM' } as Record<number, string>)[n] ?? `DXGI ${n}`;
/** Octets par bloc 4×4 (formats compressés) ou bits par pixel (non compressés) d'un format DXGI ; null si inconnu. */
function dxgiSize(n: number): { block?: number; bpp?: number } | null {
  if (n >= 70 && n <= 84) return { block: (n >= 70 && n <= 72) || (n >= 79 && n <= 81) ? 8 : 16 };
  if (n >= 94 && n <= 99) return { block: 16 };
  const bpp = n >= 1 && n <= 4 ? 128 : n >= 5 && n <= 8 ? 96 : n >= 9 && n <= 22 ? 64 : n >= 23 && n <= 47 ? 32 : n >= 48 && n <= 59 ? 16 : n >= 60 && n <= 65 ? 8 : n === 66 ? 1 : n >= 67 && n <= 69 ? 32 : n === 85 || n === 86 || n === 115 || n === 191 ? 16 : n >= 87 && n <= 93 ? 32 : n === 113 ? 8 : n === 114 ? 16 : 0;
  return bpp ? { bpp } : null;
}
const FOURCC_BLOCK: Record<string, number> = { DXT1: 8, DXT2: 16, DXT3: 16, DXT4: 16, DXT5: 16, ATI1: 8, BC4U: 8, BC4S: 8, ATI2: 16, BC5U: 16, BC5S: 16 };
export function dds(b: Buffer): AssetInfo {
  const anomalies: string[] = [], regions: Region[] = [];
  if (b.length < 128) throw new Error(`DDS tronqué : ${b.length} octets, l’en-tête en demande 128`);
  const u = (o: number) => b.readUInt32LE(o);
  if (u(4) !== 124) throw new Error(`DDS mal formé : taille d’en-tête ${u(4)} au lieu de 124 (décalage 4)`);
  if (u(76) !== 32) throw new Error(`DDS mal formé : taille de DDS_PIXELFORMAT ${u(76)} au lieu de 32 (décalage 76)`);
  const flags = u(8), h = u(12), w = u(16), depthF = u(24), declaredMips = flags & 0x20000 ? Math.max(1, u(28)) : 1, mips = Math.min(declaredMips, 32), pf = u(80), four = L(b, 84, 4), caps2 = u(112);
  const dx10 = pf & 4 && four === 'DX10';
  if (declaredMips > 32) anomalies.push(`${declaredMips} niveaux de mip déclarés : au plus 32 ont un sens (taille attendue calculée sur 32)`);
  if (dx10 && b.length < 148) throw new Error(`DDS tronqué : en-tête DX10 incomplet (${b.length} octets sur 148)`);
  const start = dx10 ? 148 : 128, info: any = {
    format: dx10 ? 'DDS (DX10)' : 'DDS', drapeaux: hex(flags), largeur: w, hauteur: h, profondeur: depthF, pas_ou_taille: u(20), niveaux: mips,
    format_pixels: { drapeaux: hex(pf), fourcc: pf & 4 ? four.replace(/\0/g, '') : null, bits_rvb: u(88), masques: [u(92), u(96), u(100), u(104)].map((x) => hex(x, 8)) }, caps: hex(u(108)), caps2: hex(caps2),
  };
  let faces = 1, layers = 1, vol = !!(caps2 & 0x200000), size: { block?: number; bpp?: number } | null = null;
  if (dx10) {
    const f = u(128), dim = u(132), misc = u(136);
    layers = Math.max(1, u(140));
    if (misc & 4) faces = 6;
    vol = dim === 4;
    size = dxgiSize(f);
    info.dx10 = { format: dxgiName(f), numero: f, dimension: ({ 2: 'texture 1D', 3: 'texture 2D', 4: 'texture 3D' } as Record<number, string>)[dim] ?? `${dim}`, drapeaux: hex(misc), tableau: layers, drapeaux2: hex(u(144)) };
  } else {
    if (caps2 & 0x200) faces = [0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000].filter((x) => caps2 & x).length || 6;
    if (pf & 4 && FOURCC_BLOCK[four]) size = { block: FOURCC_BLOCK[four] };
    else if (pf & (0x40 | 0x20000 | 0x2 | 0x200) && u(88)) size = { bpp: u(88) };
  }
  info.cube = faces === 6 ? 'oui' : 'non';
  let expected: number | null = null;
  if (size && w && h) {
    let t = 0;
    for (let m = 0; m < mips; m++) {
      const mw = Math.max(1, w >> m), mh = Math.max(1, h >> m), md = vol ? Math.max(1, (depthF || 1) >> m) : 1;
      t += (size.block ? Math.max(1, Math.ceil(mw / 4)) * Math.max(1, Math.ceil(mh / 4)) * size.block : Math.ceil((mw * size.bpp!) / 8) * mh) * md;
    }
    expected = t * faces * layers;
  }
  const payload = b.length - start;
  info.octets_attendus = expected; info.octets_presents = payload;
  regions.push({ path: 'contenu.bin', off: start, size: payload });
  let state = 'cohérent';
  if (expected === null) anomalies.push('taille attendue inconnue pour ce format de pixels : accord non vérifié');
  else if (payload < expected) { state = 'tronqué'; anomalies.push(`contenu tronqué : ${payload} octets sur ${expected} attendus`); }
  else if (payload > expected) { state = 'octets en trop'; anomalies.push(`${payload - expected} octet(s) après le contenu attendu`); }
  info.accord = state;
  return { info, regions, anomalies };
}

// ---------- GLB ----------
const IMG_EXT: Record<string, string> = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/ktx2': 'ktx2', 'image/gif': 'gif', 'image/bmp': 'bmp' };
export function glb(b: Buffer): AssetInfo {
  const anomalies: string[] = [], regions: Region[] = [];
  if (b.length < 20) throw new Error(`GLB tronqué : ${b.length} octets`);
  const version = b.readUInt32LE(4), length = b.readUInt32LE(8);
  if (version !== 2) throw new Error(`GLB de version ${version} : seule la version 2 est décrite (décalage 4)`);
  if (length !== b.length) anomalies.push(`longueur déclarée ${length}, fichier de ${b.length} octets`);
  const chunks: any[] = [];
  let json: Buffer | undefined, bin: { off: number; size: number } | undefined;
  for (let p = 12, i = 0; p + 8 <= Math.min(b.length, length); i++) {
    const n = b.readUInt32LE(p), t = b.readUInt32LE(p + 4), type = t === 0x4e4f534a ? 'JSON' : t === 0x004e4942 ? 'BIN' : hex(t, 8);
    if (i === 0 && type !== 'JSON') throw new Error(`GLB mal formé : premier bloc ${type} au lieu de JSON (décalage ${p})`);
    if (n % 4) throw new Error(`GLB mal formé : bloc ${type} de ${n} octets, non aligné sur 4 (décalage ${p})`);
    chunks.push({ type, decalage: hex(p + 8), taille: n });
    if (p + 8 + n > b.length) { anomalies.push(`bloc ${type} au-delà de la fin du fichier : non listé`); break; }
    if (type === 'JSON' && !json) { json = b.subarray(p + 8, p + 8 + n); regions.push({ path: 'scene.json', off: p + 8, size: n }); }
    else if (type === 'BIN' && !bin) { bin = { off: p + 8, size: n }; regions.push({ path: 'binaire.bin', off: p + 8, size: n }); }
    else regions.push({ path: `blocs/${i}.${type === 'BIN' ? 'bin' : 'dat'}`, off: p + 8, size: n });
    p += 8 + n;
  }
  const info: any = { format: 'glTF binaire (GLB)', version, longueur: length, blocs: chunks };
  if (json && json.length <= 16 << 20) {
    let j: any;
    try { j = JSON.parse(json.toString('utf8').replace(/[\s\0]+$/, '')); } catch (e: any) { info.json = `illisible (${e.message})`; }
    if (j) {
      info.asset = { version: j.asset?.version, generateur: j.asset?.generator, ...(j.asset?.copyright ? { copyright: j.asset.copyright } : {}) };
      info.nombres = Object.fromEntries(Object.entries(j).filter(([, v]) => Array.isArray(v)).map(([k, v]) => [k, (v as any[]).length]));
      if (j.extensionsUsed?.length) info.extensions = j.extensionsUsed;
      if (j.extensionsRequired?.length) info.extensions_requises = j.extensionsRequired;
      const buffers: any[] = j.buffers ?? [], views: any[] = j.bufferViews ?? [];
      let external = 0, dataUri = 0, lost = 0;
      (j.images ?? []).forEach((im: any, i: number) => {
        if (typeof im.uri === 'string') { if (im.uri.startsWith('data:')) dataUri++; else external++; return; }
        const v = views[im.bufferView], buf = v ? buffers[v.buffer] : undefined;
        if (!v || !buf) { lost++; return; }
        if (buf.uri !== undefined) { external++; return; }
        const o = v.byteOffset ?? 0, n = v.byteLength ?? 0;
        if (v.buffer !== 0 || !bin || o + n > bin.size || o + n > (buffers[0]?.byteLength ?? 0)) { lost++; return; }
        regions.push({ path: `images/${i}.${IMG_EXT[im.mimeType] ?? 'bin'}`, off: bin.off + o, size: n });
      });
      if (external) info.images_externes = external;
      if (dataUri) info.images_dans_le_json = dataUri;
      if (lost) anomalies.push(`${lost} image(s) dont la vue de tampon ne mène ni au bloc BIN ni à un fichier externe : non listées`);
    }
  } else if (json) info.json = 'plus de 16 Mio : nombres non lus';
  info.accord = extent(b, regions, anomalies, Math.min(length, b.length));
  return { info, regions, anomalies };
}

// ---------- KTX 1.1 et KTX2 ----------
const VK: Record<number, string> = { 0: 'UNDEFINED', 9: 'R8_UNORM', 15: 'R8_SRGB', 16: 'R8G8_UNORM', 23: 'R8G8B8_UNORM', 29: 'R8G8B8_SRGB', 37: 'R8G8B8A8_UNORM', 43: 'R8G8B8A8_SRGB', 44: 'B8G8R8A8_UNORM', 50: 'B8G8R8A8_SRGB', 64: 'A2B10G10R10_UNORM_PACK32', 70: 'R16_UNORM', 76: 'R16_SFLOAT', 83: 'R16G16_SFLOAT', 90: 'R16G16B16_SFLOAT', 91: 'R16G16B16A16_UNORM', 97: 'R16G16B16A16_SFLOAT', 100: 'R32_SFLOAT', 103: 'R32G32_SFLOAT', 106: 'R32G32B32_SFLOAT', 109: 'R32G32B32A32_SFLOAT', 122: 'B10G11R11_UFLOAT_PACK32', 123: 'E5B9G9R9_UFLOAT_PACK32' };
'BC1_RGB_UNORM BC1_RGB_SRGB BC1_RGBA_UNORM BC1_RGBA_SRGB BC2_UNORM BC2_SRGB BC3_UNORM BC3_SRGB BC4_UNORM BC4_SNORM BC5_UNORM BC5_SNORM BC6H_UFLOAT BC6H_SFLOAT BC7_UNORM BC7_SRGB ETC2_R8G8B8_UNORM ETC2_R8G8B8_SRGB ETC2_R8G8B8A1_UNORM ETC2_R8G8B8A1_SRGB ETC2_R8G8B8A8_UNORM ETC2_R8G8B8A8_SRGB EAC_R11_UNORM EAC_R11_SNORM EAC_R11G11_UNORM EAC_R11G11_SNORM'.split(' ').forEach((n, i) => { VK[131 + i] = `${n}_BLOCK`; });
['4x4', '5x4', '5x5', '6x5', '6x6', '8x5', '8x6', '8x8', '10x5', '10x6', '10x8', '10x10', '12x10', '12x12'].forEach((s, i) => { VK[157 + 2 * i] = `ASTC_${s}_UNORM_BLOCK`; VK[158 + 2 * i] = `ASTC_${s}_SRGB_BLOCK`; });
/** Paires clé/valeur KTX (longueur u32, « clé\0valeur », remplissage à 4). */
function kvPairs(d: Buffer, le: boolean): Record<string, string> {
  const out: Record<string, string> = {};
  for (let p = 0; p + 4 <= d.length && Object.keys(out).length < 200;) {
    const n = le ? d.readUInt32LE(p) : d.readUInt32BE(p), e = p + 4 + n;
    if (!n || e > d.length) break;
    const kv = d.subarray(p + 4, e), z = kv.indexOf(0), k = kv.toString('utf8', 0, z < 0 ? kv.length : z), v = z < 0 ? '' : kv.subarray(z + 1);
    out[k] = typeof v === 'string' ? v : /^[\x09\x0a\x0d\x20-\x7e]*$/.test(v.toString('latin1').replace(/\0+$/, '')) ? v.toString('utf8').replace(/\0+$/, '') : `${v.length} octets`;
    p = align4(e);
  }
  return out;
}
export function ktx(b: Buffer): AssetInfo {
  const anomalies: string[] = [], regions: Region[] = [];
  if (b[5] === 0x32) {
    if (b.length < 80) throw new Error(`KTX2 tronqué : ${b.length} octets, l’en-tête en demande 80`);
    const u = (o: number) => b.readUInt32LE(o), q = (o: number) => Number(b.readBigUInt64LE(o)), levels = u(40);
    if (levels > 32) throw new Error(`KTX2 mal formé : ${levels} niveaux (au plus 32, décalage 40)`);
    const info: any = {
      format: 'KTX2', vkFormat: VK[u(12)] ? `${VK[u(12)]} (${u(12)})` : u(12), taille_type: u(16), largeur: u(20), hauteur: u(24), profondeur: u(28), couches: u(32), faces: u(36), niveaux: levels,
      surcompression: ['aucune', 'BasisLZ', 'Zstandard', 'ZLIB'][u(44)] ?? `schéma ${u(44)}`,
      dfd: { decalage: hex(u(48)), taille: u(52) }, kvd: { decalage: hex(u(56)), taille: u(60) }, sgd: { decalage: hex(q(64)), taille: q(72) },
    };
    if (u(52)) keep(regions, anomalies, b, 'dfd.bin', u(48), u(52));
    if (u(60)) { keep(regions, anomalies, b, 'kvd.bin', u(56), u(60)); if (u(56) + u(60) <= b.length) info.cles = kvPairs(b.subarray(u(56), u(56) + u(60)), true); }
    if (q(72)) keep(regions, anomalies, b, 'sgd.bin', q(64), q(72));
    const n = Math.max(1, levels);
    if (80 + n * 24 > b.length) throw new Error(`KTX2 tronqué : index des niveaux incomplet (${80 + n * 24} octets nécessaires)`);
    info.index_niveaux = Array.from({ length: n }, (_, i) => { const o = 80 + i * 24, r = { decalage: hex(q(o)), taille: q(o + 8), taille_decompressee: q(o + 16) }; if (r.taille) keep(regions, anomalies, b, `niveaux/${i}.bin`, q(o), q(o + 8)); return r; });
    info.accord = extent(b, regions, anomalies);
    return { info, regions, anomalies };
  }
  if (b.length < 64) throw new Error(`KTX tronqué : ${b.length} octets, l’en-tête en demande 64`);
  const e = b.readUInt32LE(12);
  if (e !== 0x04030201 && e !== 0x01020304) throw new Error(`KTX mal formé : marqueur d’ordre des octets ${hex(e, 8)} (décalage 12)`);
  const le = e === 0x04030201, u = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), levels = u(56), faces = u(52), arr = u(48), kvn = u(60);
  if (levels > 32) throw new Error(`KTX mal formé : ${levels} niveaux (au plus 32, décalage 56)`);
  const info: any = { format: 'KTX 1.1', ordre: le ? 'petit-boutiste' : 'gros-boutiste', type_gl: hex(u(16)), taille_type_gl: u(20), format_gl: hex(u(24)), format_interne: hex(u(28)), format_interne_de_base: hex(u(32)), largeur: u(36), hauteur: u(40), profondeur: u(44), elements_tableau: arr, faces, niveaux: levels, octets_cles_valeurs: kvn };
  if (kvn) { keep(regions, anomalies, b, 'cles_valeurs.bin', 64, kvn); if (64 + kvn <= b.length) info.cles = kvPairs(b.subarray(64, 64 + kvn), le); }
  let p = 64 + kvn;
  for (let i = 0; i < Math.max(1, levels); i++) {
    if (p + 4 > b.length) { anomalies.push(`niveau ${i} : champ imageSize au-delà de la fin du fichier, tronqué`); break; }
    const n = u(p), size = faces === 6 && arr === 0 ? 6 * align4(n) : n;
    if (p + 4 + size > b.length) { anomalies.push(`région niveaux/${i}.bin au-delà de la fin du fichier : non listée, lecture arrêtée (tronqué)`); break; }
    regions.push({ path: `niveaux/${i}.bin`, off: p + 4, size });
    p = align4(p + 4 + size);
  }
  info.accord = extent(b, regions, anomalies);
  return { info, regions, anomalies };
}

// ---------- Bink 1 et Bink 2 ----------
/** Révisions lues par le démultiplexeur Bink de FFmpeg ; au-delà, les tables ne sont pas situées. */
const BINK_READ: Record<string, string> = { BIK: 'bfghik', KB2: 'adfghijk' };
/** Signature « BIK »/« KB2 » + révision, puis les contrôles de la sonde de FFmpeg : images, largeur (≤ 7 680), hauteur
 *  (≤ 4 800) et cadence non nulles. */
export const isBink = (b: Uint8Array) => {
  if (b.length < 44 || !(((b[0] === 0x42 && b[1] === 0x49 && b[2] === 0x4b) || (b[0] === 0x4b && b[1] === 0x42 && b[2] === 0x32)) && b[3] >= 0x61 && b[3] <= 0x7a)) return false;
  const dv = new DataView(b.buffer, b.byteOffset, b.length), w = dv.getUint32(20, true), h = dv.getUint32(24, true);
  return dv.getUint32(8, true) > 0 && w > 0 && w <= 7680 && h > 0 && h <= 4800 && dv.getUint32(28, true) > 0 && dv.getUint32(32, true) > 0;
};
export function bink(b: Buffer): AssetInfo {
  const anomalies: string[] = [], regions: Region[] = [];
  if (b.length < 44) throw new Error(`Bink tronqué : ${b.length} octets, l’en-tête en demande 44`);
  const u = (o: number) => b.readUInt32LE(o), sig = L(b, 0, 3), rev = String.fromCharCode(b[3]), frames = u(8), tracks = u(40), vflags = u(36);
  if (tracks > 256) throw new Error(`Bink mal formé : ${tracks} pistes audio (au plus 256, décalage 40)`);
  const info: any = {
    format: sig === 'KB2' ? 'Bink 2' : 'Bink', revision: rev, taille_declaree: u(4) + 8, images: frames, plus_grande_image: u(12), largeur: u(20), hauteur: u(24),
    images_par_seconde: u(32) ? Number((u(28) / u(32)).toFixed(3)) : null, frequence_images: `${u(28)}/${u(32)}`, drapeaux_video: hex(vflags),
    ...(vflags & 0x100000 ? { alpha: 'oui' } : {}), ...(vflags & 0x20000 ? { niveaux_de_gris: 'oui' } : {}), pistes_audio: tracks,
  };
  if (u(4) + 8 !== b.length) anomalies.push(`taille déclarée ${u(4) + 8}, fichier de ${b.length} octets`);
  if (u(12) > u(4) + 8) anomalies.push('plus grande image déclarée plus grande que le fichier');
  const readable = BINK_READ[sig]?.includes(rev) && !(vflags & 0x4) && !(vflags & 0x10000);
  if (!readable) { anomalies.push(`révision ${sig}${rev} ou drapeaux vidéo ${hex(vflags)} hors de ce que lit FFmpeg : tables non situées, couverture inconnue`); info.tables = null; return { info, regions, anomalies }; }
  let p = 44 + ((sig === 'BIK' && rev === 'k') || (sig === 'KB2' && 'ijk'.includes(rev)) ? 4 : 0);
  if (tracks) {
    if (p + tracks * 12 > b.length) throw new Error('Bink tronqué : tables des pistes audio incomplètes');
    const maxSize = Array.from({ length: tracks }, (_, i) => u(p + 4 * i)); p += 4 * tracks;
    const fmt = Array.from({ length: tracks }, (_, i) => ({ frequence: b.readUInt16LE(p + 4 * i), drapeaux: b.readUInt16LE(p + 4 * i + 2) })); p += 4 * tracks;
    const ids = Array.from({ length: tracks }, (_, i) => u(p + 4 * i)); p += 4 * tracks;
    info.audio = fmt.map((f, i) => ({ piste: ids[i], frequence: f.frequence, canaux: f.drapeaux & 0x2000 ? 2 : 1, codage: f.drapeaux & 0x1000 ? 'DCT' : 'RDFT', bits: f.drapeaux & 0x4000 ? 16 : 8, drapeaux: hex(f.drapeaux, 4), taille_decodee_max: maxSize[i] }));
  }
  const table = (frames + 1) * 4;
  info.table_images = { decalage: hex(p), taille: table };
  if (p + table > b.length) { anomalies.push(`table des positions des images (${hex(p)} + ${table}) au-delà de la fin du fichier : non listée`); info.accord = 'tronqué'; return { info, regions, anomalies }; }
  regions.push({ path: 'positions_images.bin', off: p, size: table });
  if (frames) {
    const first = (u(p) & ~1) >>> 0, last = (u(p + frames * 4) & ~1) >>> 0, end = last > first ? last : u(4) + 8;
    let keys = 0; for (let i = 0; i < frames; i++) if (u(p + 4 * i) & 1) keys++;
    info.images_cles = keys;
    if (first < p + table || first > b.length) anomalies.push(`première image à ${hex(first)} : hors du fichier ou dans l’en-tête`);
    else if (end > b.length) anomalies.push(`région images.bin (${hex(first)} – ${hex(end)}) au-delà de la fin du fichier (${b.length} octets) : non listée`);
    else regions.push({ path: 'images.bin', off: first, size: end - first });
  }
  info.accord = extent(b, regions, anomalies, u(4) + 8);
  return { info, regions, anomalies };
}

// ---------- Cache de pipelines Vulkan ----------
const VENDOR: Record<number, string> = { 0x1002: 'AMD', 0x10de: 'NVIDIA', 0x8086: 'Intel', 0x13b5: 'Arm', 0x5143: 'Qualcomm', 0x1010: 'Imagination', 0x106b: 'Apple', 0x14e4: 'Broadcom', 0x1ae0: 'Google (SwiftShader)', 0x19e5: 'Huawei', 0x1d17: 'Zhaoxin', 0x10001: 'Vivante', 0x10002: 'VeriSilicon', 0x10003: 'Kazan', 0x10004: 'Codeplay', 0x10005: 'Mesa', 0x10006: 'PoCL', 0x10007: 'Mobileye' };
export const isVkCache = (b: Uint8Array) => b.length >= 32 && b[0] === 32 && !b[1] && !b[2] && !b[3] && b[4] === 1 && !b[5] && !b[6] && !b[7];
export function vkPipelineCache(b: Buffer): AssetInfo {
  const anomalies: string[] = [], regions: Region[] = [];
  if (b.length < 32) throw new Error(`cache Vulkan tronqué : ${b.length} octets, l’en-tête en demande 32`);
  const hs = b.readUInt32LE(0), v = b.readUInt32LE(4), vendor = b.readUInt32LE(8);
  if (hs < 32 || hs > b.length) throw new Error(`cache Vulkan mal formé : headerSize ${hs} (décalage 0)`);
  const uuid = b.toString('hex', 16, 32);
  const info = {
    format: 'Cache de pipelines Vulkan', taille_entete: hs, version_entete: v === 1 ? 'VersionOne (1)' : v === 1000298001 ? 'Vulkan SC (1000298001)' : v,
    fabricant: VENDOR[vendor] ? `${VENDOR[vendor]} (${hex(vendor, 4)})` : `inconnu (${hex(vendor, 4)})`, peripherique: hex(b.readUInt32LE(12), 4),
    uuid: `${uuid.slice(0, 8)}-${uuid.slice(8, 12)}-${uuid.slice(12, 16)}-${uuid.slice(16, 20)}-${uuid.slice(20)}`, donnees_du_pilote: b.length - hs, accord: 'cohérent',
  };
  regions.push({ path: 'entete.bin', off: 0, size: hs });
  if (b.length > hs) regions.push({ path: 'opaque.bin', off: hs, size: b.length - hs });
  return { info, regions, anomalies };
}
