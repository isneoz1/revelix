// Code pour processeurs graphiques : SPIR-V (désassemblage et interface), DXBC/DXIL, bibliothèques Metal, CUDA (fatbin, cubin, PTX), AMD (objets de code, lots clang).
import { Bin } from '../util/bin.ts';
import { isElf, parseElf } from './elf.ts';
import { parseMsgpack } from './serial.ts';
import * as C from '../archive/codecs.ts';
import { createHash } from 'node:crypto';

// ---------- SPIR-V ----------
const N: Record<number, string> = {};
for (const [k, v] of Object.entries({
  0: 'Nop Undef SourceContinued Source SourceExtension Name MemberName String Line', 10: 'Extension ExtInstImport ExtInst', 14: 'MemoryModel EntryPoint ExecutionMode Capability', 19: 'TypeVoid TypeBool TypeInt TypeFloat TypeVector TypeMatrix TypeImage TypeSampler TypeSampledImage TypeArray TypeRuntimeArray TypeStruct TypeOpaque TypePointer TypeFunction TypeEvent TypeDeviceEvent TypeReserveId TypeQueue TypePipe TypeForwardPointer',
  41: 'ConstantTrue ConstantFalse Constant ConstantComposite ConstantSampler ConstantNull', 48: 'SpecConstantTrue SpecConstantFalse SpecConstant SpecConstantComposite SpecConstantOp', 54: 'Function FunctionParameter FunctionEnd FunctionCall', 59: 'Variable ImageTexelPointer Load Store CopyMemory CopyMemorySized AccessChain InBoundsAccessChain PtrAccessChain ArrayLength GenericPtrMemSemantics InBoundsPtrAccessChain Decorate MemberDecorate DecorationGroup GroupDecorate GroupMemberDecorate',
  77: 'VectorExtractDynamic VectorInsertDynamic VectorShuffle CompositeConstruct CompositeExtract CompositeInsert CopyObject Transpose', 86: 'SampledImage ImageSampleImplicitLod ImageSampleExplicitLod ImageSampleDrefImplicitLod ImageSampleDrefExplicitLod ImageSampleProjImplicitLod ImageSampleProjExplicitLod ImageSampleProjDrefImplicitLod ImageSampleProjDrefExplicitLod ImageFetch ImageGather ImageDrefGather ImageRead ImageWrite Image ImageQueryFormat ImageQueryOrder ImageQuerySizeLod ImageQuerySize ImageQueryLod ImageQueryLevels ImageQuerySamples',
  109: 'ConvertFToU ConvertFToS ConvertSToF ConvertUToF UConvert SConvert FConvert QuantizeToF16 ConvertPtrToU SatConvertSToU SatConvertUToS ConvertUToPtr PtrCastToGeneric GenericCastToPtr GenericCastToPtrExplicit Bitcast', 126: 'SNegate FNegate IAdd FAdd ISub FSub IMul FMul UDiv SDiv FDiv UMod SRem SMod FRem FMod VectorTimesScalar MatrixTimesScalar VectorTimesMatrix MatrixTimesVector MatrixTimesMatrix OuterProduct Dot IAddCarry ISubBorrow UMulExtended SMulExtended', 154: 'Any All IsNan IsInf IsFinite IsNormal SignBitSet LessOrGreater Ordered Unordered LogicalEqual LogicalNotEqual LogicalOr LogicalAnd LogicalNot Select IEqual INotEqual UGreaterThan SGreaterThan UGreaterThanEqual SGreaterThanEqual ULessThan SLessThan ULessThanEqual SLessThanEqual FOrdEqual FUnordEqual FOrdNotEqual FUnordNotEqual FOrdLessThan FUnordLessThan FOrdGreaterThan FUnordGreaterThan FOrdLessThanEqual FUnordLessThanEqual FOrdGreaterThanEqual FUnordGreaterThanEqual',
  194: 'ShiftRightLogical ShiftRightArithmetic ShiftLeftLogical BitwiseOr BitwiseXor BitwiseAnd Not BitFieldInsert BitFieldSExtract BitFieldUExtract BitReverse BitCount', 207: 'DPdx DPdy Fwidth DPdxFine DPdyFine FwidthFine DPdxCoarse DPdyCoarse FwidthCoarse', 218: 'EmitVertex EndPrimitive EmitStreamVertex EndStreamPrimitive', 224: 'ControlBarrier MemoryBarrier', 227: 'AtomicLoad AtomicStore AtomicExchange AtomicCompareExchange AtomicCompareExchangeWeak AtomicIIncrement AtomicIDecrement AtomicIAdd AtomicISub AtomicSMin AtomicUMin AtomicSMax AtomicUMax AtomicAnd AtomicOr AtomicXor', 245: 'Phi LoopMerge SelectionMerge Label Branch BranchConditional Switch Kill Return ReturnValue Unreachable', 317: 'NoLine', 321: 'SizeOf', 330: 'ModuleProcessed ExecutionModeId DecorateId', 400: 'CopyLogical', 5341: 'TypeAccelerationStructureKHR',
})) v.split(' ').forEach((s, i) => { N[Number(k) + i] = s; });
const NORES = new Set([0, 2, 3, 4, 5, 6, 8, 10, 14, 15, 16, 17, 39, 56, 62, 63, 64, 71, 72, 74, 75, 99, 218, 219, 220, 221, 224, 225, 228, 246, 247, 249, 250, 251, 252, 253, 254, 255, 317, 330, 331, 332]);
const ONLYRES = (op: number) => op === 7 || op === 11 || (op >= 19 && op <= 38) || op === 73 || op === 248 || op === 5341;
const STAGE = ['vertex', 'tessellation control', 'tessellation evaluation', 'geometry', 'fragment', 'compute', 'kernel'], STAGE2: Record<number, string> = { 5267: 'task', 5268: 'mesh', 5313: 'ray generation', 5314: 'intersection', 5315: 'any hit', 5316: 'closest hit', 5317: 'miss', 5318: 'callable', 5364: 'task', 5365: 'mesh' };
const STORAGE: Record<number, string> = { 0: 'UniformConstant', 1: 'Input', 2: 'Uniform', 3: 'Output', 4: 'Workgroup', 5: 'CrossWorkgroup', 6: 'Private', 7: 'Function', 8: 'Generic', 9: 'PushConstant', 10: 'AtomicCounter', 11: 'Image', 12: 'StorageBuffer' };
const DECOR: Record<number, string> = { 1: 'SpecId', 2: 'Block', 3: 'BufferBlock', 6: 'ArrayStride', 7: 'MatrixStride', 11: 'BuiltIn', 24: 'NonWritable', 25: 'NonReadable', 30: 'Location', 31: 'Component', 33: 'Binding', 34: 'DescriptorSet', 35: 'Offset' };
const CAPS: Record<number, string> = { 0: 'Matrix', 1: 'Shader', 2: 'Geometry', 3: 'Tessellation', 4: 'Addresses', 5: 'Linkage', 6: 'Kernel', 9: 'Float16', 10: 'Float64', 11: 'Int64', 22: 'Int16', 39: 'Int8', 4427: 'DrawParameters', 4433: 'StorageBuffer16BitAccess', 4448: 'StorageBuffer8BitAccess', 4479: 'RayTracingKHR', 5345: 'VulkanMemoryModel', 5347: 'PhysicalStorageBufferAddresses' };
const SRC = ['inconnu', 'ESSL', 'GLSL', 'OpenCL C', 'OpenCL C++', 'HLSL', 'C++ for OpenCL', 'SYCL', 'HERO C', 'NZSL', 'WGSL', 'Slang', 'Zig'];
export const isSpirv = (b: Uint8Array) => b.length >= 20 && b.length % 4 === 0 && ((b[0] === 3 && b[1] === 2 && b[2] === 0x23 && b[3] === 7) || (b[0] === 7 && b[1] === 0x23 && b[2] === 2 && b[3] === 3));
export function spirv(d: Uint8Array): { info: any; text: string } {
  const b = new Bin(d, d[0] === 3), W = (i: number) => b.u32(i * 4), end = d.length >> 2, ver = W(1), gen = W(2);
  const names = new Map<number, string>(), memb = new Map<string, string>(), types = new Map<number, { op: number; a: number[] }>(), deco = new Map<number, Record<string, number>>(), consts = new Map<number, number>(), vars: { id: number; ty: number; sc: number }[] = [], entries: any[] = [], caps: string[] = [], ext: string[] = [], imports = new Map<number, string>(), lines: string[] = [], strings = new Map<number, string>(), sources: string[] = [], modes = new Map<number, string[]>();
  const str = (i: number, e: number): [string, number] => { let s = ''; for (; i < e; i++) { const w = W(i); for (let k = 0; k < 4; k++) { const c = (w >>> (k * 8)) & 255; if (!c) return [Buffer.from(s, 'latin1').toString('utf8'), i + 1]; s += String.fromCharCode(c); } } return [s, i]; };
  const id = (x: number) => { const n = names.get(x); return n ? `%${n.replace(/[^\w.$]/g, '_')}_${x}` : `%${x}`; };
  const each = (f: (op: number, i: number, e: number) => void) => { for (let i = 5; i < end;) { const w = W(i), n = w >>> 16; if (!n || i + n > end) break; f(w & 0xffff, i + 1, i + n); i += n; } };
  let source = '', lang = '';
  each((op, i, e) => {
    if (op === 5) names.set(W(i), str(i + 1, e)[0]); else if (op === 6) memb.set(`${W(i)}.${W(i + 1)}`, str(i + 2, e)[0]); else if (op === 7) strings.set(W(i), str(i + 1, e)[0]);
    else if (op === 3) { lang = `${SRC[W(i)] ?? W(i)} ${W(i + 1)}`; if (e > i + 3) source += str(i + 3, e)[0]; } else if (op === 2) source += str(i, e)[0];
    else if (op === 17) caps.push(CAPS[W(i)] ?? String(W(i))); else if (op === 10) ext.push(str(i, e)[0]); else if (op === 11) imports.set(W(i), str(i + 1, e)[0]);
    else if (op === 15) { const [n, q] = str(i + 2, e); entries.push({ id: W(i + 1), nom: n, etape: STAGE[W(i)] ?? STAGE2[W(i)] ?? W(i), interface: Array.from({ length: e - q }, (_, k) => W(q + k)) }); }
    else if (op === 16) { const a = Array.from({ length: e - i - 1 }, (_, k) => W(i + 1 + k)), M: Record<number, string> = { 7: 'OriginUpperLeft', 9: 'EarlyFragmentTests', 12: 'DepthReplacing', 17: 'LocalSize', 22: 'Triangles', 26: 'OutputVertices', 5269: 'OutputLinesNV' }; modes.set(W(i), [...(modes.get(W(i)) ?? []), `${M[a[0]] ?? a[0]}${a.length > 1 ? ' ' + a.slice(1).join('×') : ''}`]); }
    else if (op === 71) { const r = deco.get(W(i)) ?? {}; r[DECOR[W(i + 1)] ?? `d${W(i + 1)}`] = e > i + 2 ? W(i + 2) : 1; deco.set(W(i), r); }
    else if (op >= 19 && op <= 33) types.set(W(i), { op, a: Array.from({ length: e - i - 1 }, (_, k) => W(i + 1 + k)) });
    else if (op === 43) consts.set(W(i + 1), W(i + 2)); else if (op === 59) vars.push({ ty: W(i), id: W(i + 1), sc: W(i + 2) });
  });
  const ty = (t: number, d2 = 0): string => { const q = types.get(t); if (!q || d2 > 6) return `%${t}`; const a = q.a; switch (q.op) { case 19: return 'void'; case 20: return 'bool'; case 21: return `${a[1] ? 'int' : 'uint'}${a[0] === 32 ? '' : a[0]}`; case 22: return a[0] === 32 ? 'float' : a[0] === 64 ? 'double' : `float${a[0]}`; case 23: return `${ty(a[0], d2 + 1)}${a[1]}`; case 24: return `mat${a[1]}(${ty(a[0], d2 + 1)})`; case 25: return `image${['1D', '2D', '3D', 'Cube', 'Rect', 'Buffer', 'Subpass'][a[1]] ?? ''}`; case 26: return 'sampler'; case 27: return `sampled ${ty(a[0], d2 + 1)}`; case 28: return `${ty(a[0], d2 + 1)}[${consts.get(a[1]) ?? '?'}]`; case 29: return `${ty(a[0], d2 + 1)}[]`; case 30: return names.get(t) || `struct{${a.map((m, k) => `${ty(m, d2 + 1)} ${memb.get(`${t}.${k}`) ?? `m${k}`}`).join('; ')}}`; case 32: return `${ty(a[1], d2 + 1)}*`; case 33: return `fn(${a.slice(1).map((m) => ty(m, d2 + 1)).join(', ')}) → ${ty(a[0], d2 + 1)}`; } return `%${t}`; };
  each((op, i, e) => {
    if ((op >= 2 && op <= 8) || op === 71 || op === 72 || op === 317) return;
    const a = Array.from({ length: e - i }, (_, k) => W(i + k)), nm = N[op] ?? `Op${op}`, I = op === 54 || op === 56 || op < 54 ? '' : op === 248 ? '  ' : '    ';
    let s: string;
    if (op === 15) s = `OpEntryPoint ${entries.find((x) => x.id === a[1])?.etape} ${id(a[1])} "${entries.find((x) => x.id === a[1])?.nom}"`;
    else if (op === 17) s = `OpCapability ${CAPS[a[0]] ?? a[0]}`; else if (op === 10) s = `OpExtension "${str(i, e)[0]}"`; else if (op === 11) s = `${id(a[0])} = OpExtInstImport "${imports.get(a[0])}"`;
    else if (op === 43) { const t = types.get(a[0]), v = t?.op === 22 && t.a[0] === 32 ? new DataView(Uint32Array.of(a[2]).buffer).getFloat32(0, true) : t?.op === 21 && t.a[1] ? a[2] | 0 : a[2]; s = `${id(a[1])} = OpConstant ${ty(a[0])} ${v}`; }
    else if (op === 59) s = `${id(a[1])} = OpVariable ${ty(a[0])} ${STORAGE[a[2]] ?? a[2]}`;
    else if (op === 12) s = `${id(a[1])} = OpExtInst ${ty(a[0])} ${imports.get(a[2]) ?? id(a[2])} ${a[3]} ${a.slice(4).map(id).join(' ')}`;
    else if (ONLYRES(op)) s = `${id(a[0])} = Op${nm} ${op >= 19 && op <= 33 ? ty(a[0]) : a.slice(1).map(id).join(' ')}`;
    else if (NORES.has(op) || !N[op]) s = `Op${nm} ${a.map(id).join(' ')}`;
    else s = `${id(a[1])} = Op${nm} ${ty(a[0])} ${a.slice(2).map((x, k) => ((op === 81 && k > 0) || (op === 82 && k > 1) || (op === 79 && k > 1) ? String(x) : id(x))).join(' ')}`;
    lines.push(I + s.trimEnd());
  });
  const io = (sc: number) => vars.filter((v) => v.sc === sc).map((v) => { const q = deco.get(v.id) ?? {}, t = types.get(v.ty); return { nom: names.get(v.id) || `%${v.id}`, type: ty(t?.a[1] ?? v.ty), ...(q.Location !== undefined ? { location: q.Location } : {}), ...(q.DescriptorSet !== undefined ? { ensemble: q.DescriptorSet } : {}), ...(q.Binding !== undefined ? { liaison: q.Binding } : {}), ...(q.BuiltIn !== undefined ? { integre: q.BuiltIn } : {}) }; });
  for (const s of strings.values()) if (/\.(glsl|hlsl|vert|frag|comp|slang|wgsl|cl)\b/i.test(s)) sources.push(s);
  return { info: { format: 'SPIR-V', version: `${(ver >> 16) & 255}.${(ver >> 8) & 255}`, generateur: `0x${gen.toString(16)}`, langage: lang || undefined, capacites: caps, extensions: ext, points_entree: entries.map((x) => ({ nom: x.nom, etape: x.etape, modes: modes.get(x.id) })), entrees: io(1), sorties: io(3), ressources: [...io(0), ...io(2), ...io(12)], constantes_poussees: io(9), fichiers_source: sources.length ? sources : undefined, source_integree: source || undefined, instructions: lines.length }, text: lines.join('\n') };
}

// ---------- DirectX ----------
const SV = ['vertex', 'pixel', 'geometry', 'hull', 'domain', 'compute'], KIND: Record<number, string> = { 0: 'pixel', 1: 'vertex', 2: 'geometry', 3: 'hull', 4: 'domain', 5: 'compute', 6: 'library', 13: 'mesh', 14: 'amplification' };
export const isDxbc = (b: Uint8Array) => b.length > 32 && b[0] === 0x44 && b[1] === 0x58 && b[2] === 0x42 && b[3] === 0x43;
export function dxbc(d: Uint8Array): any {
  const b = new Bin(d), n = b.u32(28), out: any = { format: 'DXBC', taille: b.u32(24), blocs: [] }, z = (o: number) => b.cstr(o, 256);
  for (let i = 0; i < n && i < 64; i++) {
    const o = b.u32(32 + i * 4), tag = Buffer.from(d.buffer, d.byteOffset + o, 4).toString('latin1'), size = b.u32(o + 4), p = o + 8;
    out.blocs.push(`${tag} (${size})`);
    try {
      if (tag === 'SHDR' || tag === 'SHEX') { const v = b.u32(p); out.nuanceur = `${v >>> 16 === 0xfff0 ? 'bibliothèque' : SV[v >>> 16 === 0 ? 1 : v >>> 16 === 1 ? 0 : v >>> 16] ?? v >>> 16} ${(v >> 4) & 15}.${v & 15}`; out.mots_de_code = b.u32(p + 4); }
      else if (tag === 'DXIL' || tag === 'ILDB') { const v = b.u32(p); out.nuanceur = `${KIND[v >>> 16] ?? v >>> 16} ${(v >> 4) & 15}.${v & 15}`; out.dxil = { version: `${b.u8(p + 13)}.${b.u8(p + 12)}`, bitcode: { decalage: '0x' + (p + 8 + b.u32(p + 16)).toString(16), taille: b.u32(p + 20) }, ...(tag === 'ILDB' ? { debogage: true } : {}) }; }
      else if (/^[IOP]S(GN|G1|G5)$/.test(tag)) { const k = b.u32(p), st = tag.endsWith('G1') ? 32 : tag.endsWith('G5') ? 28 : 24, sh = tag.endsWith('G1') || tag.endsWith('G5') ? 4 : 0, L: any[] = []; for (let j = 0; j < k && j < 64; j++) { const q = p + 8 + j * st; L.push({ semantique: z(p + b.u32(q + sh)) + (b.u32(q + sh + 4) || ''), registre: b.u32(q + sh + 16), type: ['?', 'uint', 'int', 'float'][b.u32(q + sh + 12)] ?? '?', masque: 'xyzw'.split('').filter((_, w) => (b.u8(q + sh + 20) >> w) & 1).join('') }); } out[tag[0] === 'I' ? 'entrees' : tag[0] === 'O' ? 'sorties' : 'constantes_de_patch'] = L; }
      else if (tag === 'RDEF') { const nb = b.u32(p + 8), bo = p + b.u32(p + 12), nc = b.u32(p), co = p + b.u32(p + 4), T = ['cbuffer', 'tbuffer', 'texture', 'sampler', 'UAV', 'structured', 'RWStructured', 'ByteAddress', 'RWByteAddress']; out.ressources = Array.from({ length: Math.min(nb, 128) }, (_, j) => { const q = bo + j * 32; return { nom: z(p + b.u32(q)), type: T[b.u32(q + 4)] ?? b.u32(q + 4), registre: b.u32(q + 20), nombre: b.u32(q + 24) }; }); out.tampons = Array.from({ length: Math.min(nc, 64) }, (_, j) => { const q = co + j * 24, nv = b.u32(q + 4), vo = p + b.u32(q + 8), st = b.u32(p + 16) >= 0x500 ? 40 : 24; return { nom: z(p + b.u32(q)), taille: b.u32(q + 12), variables: Array.from({ length: Math.min(nv, 128) }, (_2, m) => `${z(p + b.u32(vo + m * st))} @${b.u32(vo + m * st + 4)} (${b.u32(vo + m * st + 8)} o)`) }; }); out.compilateur = z(p + b.u32(p + 24)); }
      else if (tag === 'STAT') out.statistiques = { instructions: b.u32(p), registres: b.u32(p + 4), definitions: b.u32(p + 8) };
      else if (tag === 'ILDN') out.fichier_debogage = z(p + 4); else if (tag === 'RTS0') out.signature_racine = { version: b.u32(p), parametres: b.u32(p + 4), echantillonneurs: b.u32(p + 12) };
    } catch { out.blocs[out.blocs.length - 1] += ' illisible'; }
  }
  return out;
}
// ---------- Metal, CUDA, AMD ----------
export const isMetallib = (b: Uint8Array) => b.length > 88 && b[0] === 0x4d && b[1] === 0x54 && b[2] === 0x4c && b[3] === 0x42;
export function metallib(d: Uint8Array): any {
  const b = new Bin(d), fo = b.n64(24), n = b.u32(fo), fns: any[] = [], T = ['vertex', 'fragment', 'kernel', 'unqualified', 'visible', 'extern', 'intersection', 'mesh', 'object'];
  let p = fo + 4;
  for (let i = 0; i < n && i < 10000 && b.has(p, 4); i++) { const e = p + b.u32(p); let q = p + 4; const f: any = {}; while (q < e) { const tag = Buffer.from(d.buffer, d.byteOffset + q, 4).toString('latin1'); if (tag === 'ENDT') break; const l = b.u16(q + 4), v = q + 6; if (tag === 'NAME') f.nom = b.cstr(v, l); else if (tag === 'TYPE') f.type = T[b.u8(v)] ?? b.u8(v); else if (tag === 'HASH') f.sha256 = Buffer.from(d.buffer, d.byteOffset + v, Math.min(32, l)).toString('hex').slice(0, 16) + '…'; else if (tag === 'OFFT') f.bitcode = '0x' + (b.n64(72) + b.n64(v + 16)).toString(16); else if (tag === 'MDSZ') f.taille = b.n64(v); else if (tag === 'VERS') f.air = `${b.u16(v)}.${b.u16(v + 2)}, Metal ${b.u16(v + 4)}.${b.u16(v + 6)}`; q = v + l; } fns.push(f); p = e; }
  return { format: 'Bibliothèque Metal', version: `${b.u16(6)}.${b.u16(8)}`, plateforme: ({ 1: 'macOS', 2: 'iOS', 3: 'tvOS', 4: 'watchOS' } as any)[b.u8(10) & 0x7f], taille: b.n64(16), fonctions: fns };
}
/** PTX : version, cible, noyaux (.entry) et fonctions (.func). */
function ptxFacts(t: string): any { return { version: t.match(/\.version\s+([\d.]+)/)?.[1], cible: t.match(/\.target\s+([^\n]+)/)?.[1]?.trim(), noyaux: [...t.matchAll(/\.entry\s+([\w$]+)/g)].map((m) => m[1]), fonctions: [...t.matchAll(/\.func\s+(?:\([^)]*\)\s*)?([\w$]+)/g)].map((m) => m[1]) }; }
/** Fatbins CUDA (0xBA55ED50) : chaque entrée (PTX ou cubin), son architecture, et son contenu quand il se lit :
 *  en clair, ou compressé en blocs LZ4 bruts ou en Zstandard (décodage gardé seulement s'il donne la taille déclarée
 *  et un contenu reconnu : texte PTX ou ELF). */
export function fatbins(d: Uint8Array): any[] {
  const out: any[] = [], buf = Buffer.from(d.buffer, d.byteOffset, d.length), b = new Bin(d), sig = Buffer.from([0x50, 0xed, 0x55, 0xba]);
  for (let i = buf.indexOf(sig); i >= 0 && out.length < 200; i = buf.indexOf(sig, i + 4)) {
    if (!b.has(i, 16)) break;
    const hs = b.u16(i + 6), end = i + hs + b.n64(i + 8);
    if (b.u16(i + 4) !== 1 || end > d.length) continue;
    for (let p = i + hs; p + 64 <= end && out.length < 200;) {
      const kind = b.u16(p), h = b.u32(p + 4), sz = b.n64(p + 8), csz = b.u32(p + 16), fl = b.n64(p + 40), dsz = b.n64(p + 56);
      if (!h || !sz || p + h + sz > end + 8) break;
      const comp = !!(fl & 0x2000) || !!(fl & 0x8000) || csz !== 0, raw = buf.subarray(p + h, p + h + (comp && csz ? csz : sz));
      const row: any = { decalage: '0x' + (p + h).toString(16), contenu: kind === 1 ? 'PTX' : kind === 2 ? 'code ELF (cubin)' : `type ${kind}`, architecture: `sm_${b.u32(p + 28)}`, taille: sz, compresse: comp, bits: fl & 1 ? 64 : 32, ...(fl & 2 ? { debogage: true } : {}) };
      let plain: Buffer | null = comp ? null : buf.subarray(p + h, p + h + sz);
      if (comp) {
        const tries: [string, () => Buffer][] = raw[0] === 0x28 && raw[1] === 0xb5 && raw[2] === 0x2f && raw[3] === 0xfd ? [['Zstandard', () => C.zstd(raw)]] : dsz > 0 && dsz < 1 << 29 ? [['LZ4 (blocs bruts)', () => C.lz4Block(raw, dsz)]] : [];
        for (const [codec, f] of tries) { try { const x = f(); const ok = kind === 1 ? /\.version\s+\d/.test(x.subarray(0, 4096).toString('latin1')) : x[0] === 0x7f && x[1] === 0x45; if (ok) { plain = x; row.codec = codec; row.taille_decompressee = x.length; } } catch { /* codec non reconnu */ } }
        if (!plain) row.lecture = 'compressé : codec non décodé (contenu non examiné)';
      }
      if (plain) {
        if (kind === 1) Object.assign(row, ptxFacts(plain.toString('latin1')));
        else if (kind === 2) { const g = gpuElf(plain); if (g) row.cubin = { architecture: g.architecture, noyaux: g.noyaux?.map((k: any) => k.nom) }; }
      }
      out.push(row);
      p += h + sz;
    }
  }
  return out;
}
export function offloadBundle(d: Uint8Array): any[] { const b = new Bin(d), M = '__CLANG_OFFLOAD_BUNDLE__', buf = Buffer.from(d.buffer, d.byteOffset, d.length), out: any[] = []; for (let i = buf.indexOf(M); i >= 0 && out.length < 200; i = buf.indexOf(M, i + 1)) { const n = b.n64(i + 24); let p = i + 32; for (let k = 0; k < n && k < 64; k++) { const off = b.n64(p), sz = b.n64(p + 8), l = b.n64(p + 16); if (l > 400) break; out.push({ cible: buf.toString('latin1', p + 24, p + 24 + l), decalage: '0x' + (i + off).toString(16), taille: sz }); p += 24 + l; } } return out; }
/** Lots de déchargement clang compressés « CCOB » (v1 : taille décompressée u32 ; v2 : taille totale u32 ; v3 : tailles
 *  u64), méthode 0 zlib ou 1 Zstandard, MD5 tronqué (8 premiers octets) vérifié sur le contenu décompressé, puis les
 *  cibles du lot qu'il contient. */
export function compressedBundles(d: Uint8Array): any[] {
  const buf = Buffer.from(d.buffer, d.byteOffset, d.length), out: any[] = [];
  for (let i = buf.indexOf('CCOB'); i >= 0 && out.length < 200; i = buf.indexOf('CCOB', i + 4)) {
    if (i + 24 > buf.length) break;
    const v = buf.readUInt16LE(i + 4), m = buf.readUInt16LE(i + 6);
    if (v < 1 || v > 3 || m > 1) continue;
    const total = v === 2 ? buf.readUInt32LE(i + 8) : v === 3 ? Number(buf.readBigUInt64LE(i + 8)) : 0;
    const usz = v === 1 ? buf.readUInt32LE(i + 8) : v === 2 ? buf.readUInt32LE(i + 12) : Number(buf.readBigUInt64LE(i + 16));
    const hoff = v === 1 ? 12 : v === 2 ? 16 : 24, head = hoff + 8, hash = buf.subarray(i + hoff, i + head);
    const row: any = { decalage: '0x' + i.toString(16), version: v, methode: m ? 'Zstandard' : 'zlib', taille_decompressee: usz, ...(total ? { taille_totale: total } : {}) };
    if (usz > 1 << 30) { row.lecture = 'taille décompressée invraisemblable : non décodé'; out.push(row); continue; }
    const comp = buf.subarray(i + head, total ? i + total : buf.length);
    try {
      const x = m ? C.zstd(comp) : C.inflateTolerant(comp, 'zlib');
      const md5 = createHash('md5').update(x).digest().subarray(0, 8);
      row.md5 = md5.equals(hash) ? 'accord' : `désaccord (déclaré ${hash.toString('hex')}, calculé ${md5.toString('hex')})`;
      if (x.length !== usz) row.taille_lue = x.length;
      row.cibles = offloadBundle(x).map((q) => q.cible);
    } catch (e: any) { row.lecture = `décompression impossible : ${e.message}`; }
    out.push(row);
  }
  return out;
}
export function gpuElf(d: Uint8Array): any | null {
  if (!isElf(d)) return null;
  const e = parseElf(d, { entropies: false });
  if (e.machine === 190) { const fl = e.flags & 0xff; return { format: 'CUDA cubin', architecture: `sm_${fl || (e.flags >> 8) & 0xff}`, noyaux: e.sections.filter((s) => s.name.startsWith('.text.')).map((s) => ({ nom: s.name.slice(6), taille: s.size })), constantes: e.sections.filter((s) => /^\.nv\.constant/.test(s.name)).length, partage: e.sections.filter((s) => /^\.nv\.shared\./.test(s.name)).map((s) => `${s.name.slice(11)} (${s.size})`) }; }
  if (e.machine === 224) return amdgpu(d, e);
  return null;
}
// EF_AMDGPU_MACH (LLVM BinaryFormat/ELF.h) : processeur visé par l'objet de code
const GFX: Record<number, string> = { 0x20: 'gfx600', 0x21: 'gfx601', 0x22: 'gfx700', 0x23: 'gfx701', 0x24: 'gfx702', 0x25: 'gfx703', 0x26: 'gfx704', 0x28: 'gfx801', 0x29: 'gfx802', 0x2a: 'gfx803', 0x2b: 'gfx810', 0x2c: 'gfx900', 0x2d: 'gfx902', 0x2e: 'gfx904', 0x2f: 'gfx906', 0x30: 'gfx908', 0x31: 'gfx909', 0x32: 'gfx90c', 0x33: 'gfx1010', 0x34: 'gfx1011', 0x35: 'gfx1012', 0x36: 'gfx1030', 0x37: 'gfx1031', 0x38: 'gfx1032', 0x39: 'gfx1033', 0x3a: 'gfx602', 0x3b: 'gfx705', 0x3c: 'gfx805', 0x3d: 'gfx1035', 0x3e: 'gfx1034', 0x3f: 'gfx90a', 0x40: 'gfx940', 0x41: 'gfx1100', 0x42: 'gfx1013', 0x43: 'gfx1150', 0x44: 'gfx1103', 0x45: 'gfx1036', 0x46: 'gfx1101', 0x47: 'gfx1102', 0x48: 'gfx1200', 0x4a: 'gfx1151', 0x4b: 'gfx941', 0x4c: 'gfx942', 0x4e: 'gfx1201', 0x4f: 'gfx950', 0x51: 'gfx9-generic', 0x52: 'gfx10-1-generic', 0x53: 'gfx10-3-generic', 0x54: 'gfx11-generic', 0x55: 'gfx1152' };
const AMD_ABI: Record<number, string> = { 64: 'HSA', 65: 'PAL', 66: 'Mesa 3D' };
/** Objet de code AMD : processeur, ABI (version de l'objet), options xnack et sramecc, noyaux et leurs métadonnées
 *  (note « AMDGPU » de type 32, MessagePack : amdhsa.kernels, amdpal.pipelines). */
function amdgpu(d: Uint8Array, e: ReturnType<typeof parseElf>): any {
  const f = e.flags, osabi = d[7], abiv = d[8], mach = f & 0xff, notes: string[] = [];
  const v4 = osabi === 64 && abiv >= 2;
  const feat = (val: number, lbl: string) => (v4 ? ({ 0: 'non prise en charge', 1: 'au choix', 2: 'désactivée', 3: 'activée' } as Record<number, string>)[val] : val ? 'activée' : 'désactivée') + ` (${lbl})`;
  const out: any = {
    format: `AMD GPU (${AMD_ABI[osabi] ?? `ABI ${osabi}`})`, processeur: GFX[mach] ?? `inconnu (EF_AMDGPU_MACH 0x${mach.toString(16)})`,
    ...(osabi === 64 ? { version_objet: abiv + 2 } : {}),
    xnack: feat(v4 ? (f >> 8) & 3 : (f >> 8) & 1, 'xnack'), sramecc: feat(v4 ? (f >> 10) & 3 : (f >> 9) & 1, 'sramecc'), drapeaux: '0x' + f.toString(16),
  };
  const all = [...e.dynsyms, ...e.symbols];
  out.noyaux = [...new Set(all.filter((s) => s.name.endsWith('.kd')).map((s) => s.name.slice(0, -3)))].map((n) => { const s = all.find((q) => q.name === n); return { nom: n, taille: s?.size }; });
  // Note de métadonnées (zones PT_NOTE, sinon sections SHT_NOTE)
  const buf = Buffer.from(d.buffer, d.byteOffset, d.length), areas = [...e.segments.filter((s) => s.type === 4).map((s) => [s.off, s.filesz]), ...e.sections.filter((s) => s.type === 7).map((s) => [s.off, s.size])];
  let meta: any;
  for (const [off, size] of areas) {
    for (let p = off; p + 12 <= off + size && p + 12 <= buf.length;) {
      const ns = buf.readUInt32LE(p), ds = buf.readUInt32LE(p + 4), ty = buf.readUInt32LE(p + 8), q = p + 12 + ((ns + 3) & ~3);
      if (ns > 256 || q + ds > buf.length) break;
      if (buf.toString('latin1', p + 12, p + 12 + ns).replace(/\0+$/, '') === 'AMDGPU' && ty === 32 && !meta) { try { meta = parseMsgpack(buf.subarray(q, q + ds)); } catch (x: any) { notes.push(`métadonnées AMDGPU illisibles : ${x.message}`); } }
      p = q + ((ds + 3) & ~3);
    }
    if (meta) break;
  }
  if (meta && typeof meta === 'object') {
    if (meta['amdhsa.target']) out.cible = meta['amdhsa.target'];
    if (meta['amdhsa.version']) out.version_metadonnees = meta['amdhsa.version'].join('.');
    const ks: any[] = meta['amdhsa.kernels'] ?? [];
    if (ks.length) out.noyaux = ks.map((k) => ({ nom: k['.name'], symbole: k['.symbol'], arguments: (k['.args'] ?? []).map((a: any) => `${a['.name'] ?? ''}${a['.type_name'] ? `: ${a['.type_name']}` : ''} [${a['.value_kind'] ?? '?'}${a['.address_space'] ? `, ${a['.address_space']}` : ''}, ${a['.size'] ?? '?'} o]`.trim()), memoire_partagee: k['.group_segment_fixed_size'], memoire_privee: k['.private_segment_fixed_size'], arguments_octets: k['.kernarg_segment_size'], groupe_max: k['.max_flat_workgroup_size'], sgpr: k['.sgpr_count'], vgpr: k['.vgpr_count'], ...(k['.agpr_count'] !== undefined ? { agpr: k['.agpr_count'] } : {}), front_d_onde: k['.wavefront_size'], ...(k['.uses_dynamic_stack'] ? { pile_dynamique: true } : {}) }));
    const pl: any[] = meta['amdpal.pipelines'] ?? [];
    if (pl.length) out.pipelines_pal = pl.map((x) => ({ nom: x['.name'] ?? x['.internal_pipeline_hash']?.join?.('-'), type: x['.type'], etages: Object.keys(x['.shaders'] ?? x['.hardware_stages'] ?? {}) }));
    if (meta['amdpal.version']) out.version_pal = meta['amdpal.version'].join('.');
  } else if (osabi === 64 && abiv >= 1) notes.push('note de métadonnées AMDGPU absente');
  if (notes.length) out.remarques = notes;
  return out;
}
/** Programme GPU : le format est reconnu par son contenu. */
export function gpuInspect(d: Uint8Array): { info: any; text?: string } | null {
  if (isSpirv(d)) return spirv(d);
  if (isDxbc(d)) return { info: dxbc(d) };
  if (isMetallib(d)) return { info: metallib(d) };
  const g = gpuElf(d);
  if (g) return { info: g };
  const s = Buffer.from(d.buffer, d.byteOffset, Math.min(d.length, 4096)).toString('latin1');
  if (/^\s*(\/\/[^\n]*\n\s*)*\.version\s+\d/.test(s)) { const t = Buffer.from(d.buffer, d.byteOffset, d.length).toString('latin1'); return { info: { format: 'PTX', version: t.match(/\.version\s+([\d.]+)/)?.[1], cible: t.match(/\.target\s+(\S+)/)?.[1], noyaux: [...t.matchAll(/\.entry\s+(\w+)/g)].map((m) => m[1]), fonctions: [...t.matchAll(/\.func\s+(?:\([^)]*\)\s*)?(\w+)/g)].map((m) => m[1]) } }; }
  const fb = fatbins(d), ob = offloadBundle(d), cc = compressedBundles(d), spv: any[] = [], dx: any[] = [], ml: any[] = [];
  const buf = Buffer.from(d.buffer, d.byteOffset, d.length);
  for (let i = buf.indexOf(Buffer.from([3, 2, 0x23, 7])); i >= 0 && spv.length < 200; i = buf.indexOf(Buffer.from([3, 2, 0x23, 7]), i + 4)) if (i % 4 === 0 && buf[i + 4] === 0 && buf[i + 6] === 1) spv.push('0x' + i.toString(16));
  for (let i = buf.indexOf('DXBC'); i >= 0 && dx.length < 200; i = buf.indexOf('DXBC', i + 4)) if (i + 32 < buf.length && buf.readUInt32LE(i + 20) === 1 && buf.readUInt32LE(i + 24) <= buf.length - i) dx.push({ decalage: '0x' + i.toString(16), taille: buf.readUInt32LE(i + 24) });
  for (let i = buf.indexOf('MTLB'); i >= 0 && ml.length < 50; i = buf.indexOf('MTLB', i + 4)) ml.push('0x' + i.toString(16));
  if (!fb.length && !ob.length && !cc.length && !spv.length && !dx.length && !ml.length) return null;
  return { info: { format: 'contenus GPU intégrés', ...(fb.length ? { cuda: fb } : {}), ...(ob.length ? { lots_clang: ob } : {}), ...(cc.length ? { lots_compresses: cc } : {}), ...(spv.length ? { spirv: spv } : {}), ...(dx.length ? { directx: dx } : {}), ...(ml.length ? { metal: ml } : {}) } };
}
