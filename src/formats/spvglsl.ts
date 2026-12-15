// SPIR-V → readable GLSL-like source: interface declarations, functions, loops and conditions restored.
import { Bin } from '../util/bin.ts';
import { cutTail } from '../util/scan.ts';

interface Ins { op: number; a: number[]; res: number; ty: number; arg: number[]; str?: string }
interface Blk { id: number; phis: Ins[]; ins: Ins[]; term: Ins | null; merge?: { loop: boolean; m: number; c: number } }
interface Fn { id: number; type: number; ret: number; params: Ins[]; blocks: Map<number, Blk>; entry: number; name: string }
const P = { atom: 20, post: 18, un: 15, mul: 13, add: 12, sh: 11, rel: 10, eq: 9, and: 8, xor: 7, or: 6, land: 5, lor: 3, tern: 2, low: 0 };
const EXT: Record<number, string> = {}; 'round roundEven trunc abs abs sign sign floor ceil fract radians degrees sin cos tan asin acos atan sinh cosh tanh asinh acosh atanh atan pow exp log exp2 log2 sqrt inversesqrt determinant inverse modf modf min min min max max max clamp clamp clamp mix mix step smoothstep fma frexp frexp ldexp packSnorm4x8 packUnorm4x8 packSnorm2x16 packUnorm2x16 packHalf2x16 packDouble2x32 unpackSnorm2x16 unpackUnorm2x16 unpackHalf2x16 unpackSnorm4x8 unpackUnorm4x8 unpackDouble2x32 length distance cross normalize faceforward reflect refract findLSB findMSB findMSB interpolateAtCentroid interpolateAtSample interpolateAtOffset min max clamp'.split(' ').forEach((s, i) => { EXT[i + 1] = s; });
const BUILTIN: Record<number, string> = { 0: 'gl_Position', 1: 'gl_PointSize', 3: 'gl_ClipDistance', 4: 'gl_CullDistance', 5: 'gl_VertexID', 6: 'gl_InstanceID', 7: 'gl_PrimitiveID', 8: 'gl_InvocationID', 9: 'gl_Layer', 10: 'gl_ViewportIndex', 11: 'gl_TessLevelOuter', 12: 'gl_TessLevelInner', 13: 'gl_TessCoord', 14: 'gl_PatchVerticesIn', 15: 'gl_FragCoord', 16: 'gl_PointCoord', 17: 'gl_FrontFacing', 18: 'gl_SampleID', 19: 'gl_SamplePosition', 20: 'gl_SampleMask', 22: 'gl_FragDepth', 23: 'gl_HelperInvocation', 24: 'gl_NumWorkGroups', 25: 'gl_WorkGroupSize', 26: 'gl_WorkGroupID', 27: 'gl_LocalInvocationID', 28: 'gl_GlobalInvocationID', 29: 'gl_LocalInvocationIndex', 36: 'gl_SubgroupSize', 40: 'gl_SubgroupInvocationID', 42: 'gl_VertexIndex', 43: 'gl_InstanceIndex', 4424: 'gl_BaseVertex', 4425: 'gl_BaseInstance', 4426: 'gl_DrawID', 4440: 'gl_ViewIndex', 5014: 'gl_FragStencilRef', 5294: 'gl_PrimitivePointIndicesEXT', 5295: 'gl_PrimitiveLineIndicesEXT', 5296: 'gl_PrimitiveTriangleIndicesEXT', 5299: 'gl_CullPrimitiveEXT', 5319: 'gl_LaunchIDEXT', 5320: 'gl_LaunchSizeEXT', 5321: 'gl_WorldRayOriginEXT', 5322: 'gl_WorldRayDirectionEXT', 5323: 'gl_ObjectRayOriginEXT', 5324: 'gl_ObjectRayDirectionEXT', 5325: 'gl_RayTminEXT', 5326: 'gl_RayTmaxEXT', 5327: 'gl_InstanceCustomIndexEXT', 5330: 'gl_ObjectToWorldEXT', 5331: 'gl_WorldToObjectEXT', 5333: 'gl_HitKindEXT', 5351: 'gl_IncomingRayFlagsEXT', 5352: 'gl_GeometryIndexEXT' };
const DIM = ['1D', '2D', '3D', 'Cube', '2DRect', 'Buffer', 'SubpassInput'];
const MODES: Record<number, string> = { 1: 'invocations', 2: 'equal_spacing', 3: 'fractional_even_spacing', 4: 'fractional_odd_spacing', 5: 'cw', 6: 'ccw', 7: 'origin_upper_left', 8: 'origin_lower_left', 9: 'early_fragment_tests', 10: 'point_mode', 12: 'depth_any', 17: 'local_size', 19: 'points', 20: 'lines', 21: 'lines_adjacency', 22: 'triangles', 23: 'triangles_adjacency', 24: 'quads', 25: 'isolines', 26: 'max_vertices', 27: 'points', 28: 'line_strip', 29: 'triangle_strip', 5269: 'lines', 5270: 'max_primitives', 5298: 'triangles' };
const ATOM: Record<number, string> = { 229: 'Exchange', 230: 'CompSwap', 234: 'Add', 235: 'Add', 236: 'Min', 237: 'Min', 238: 'Max', 239: 'Max', 240: 'And', 241: 'Or', 242: 'Xor' };

export function spirvSource(d: Uint8Array, opts: { entry?: string } = {}): string { try { return source(d, opts); } catch (e: any) { if (e instanceof TypeError || e instanceof RangeError) throw new Error('inconsistent or truncated SPIR-V'); throw e; } }
function source(d: Uint8Array, opts: { entry?: string }): string {
  const b = new Bin(d, d[0] === 3), end = d.length >> 2, W = (i: number) => b.u32(i * 4);
  const names = new Map<number, string>(), memb = new Map<string, string>(), types = new Map<number, Ins>(), consts = new Map<number, Ins>(), deco = new Map<number, Map<number, number[]>>(), mdeco = new Map<string, Map<number, number[]>>(), glob: Ins[] = [], entries: { id: number; name: string; model: number; iface: number[] }[] = [], modes = new Map<number, number[][]>(), ext = new Map<number, string>(), fns: Fn[] = [], resTy = new Map<number, number>(), spec = new Set<number>(), caps = new Set<number>();
  const str = (i: number, e: number): [string, number] => { const c: number[] = []; for (; i < e; i++) { const w = W(i); for (let k = 0; k < 4; k++) { const x = (w >>> (k * 8)) & 255; if (!x) return [Buffer.from(c).toString('utf8'), i + 1]; c.push(x); } } return [Buffer.from(c).toString('utf8'), i]; };
  const NR = new Set([0, 2, 3, 4, 5, 6, 8, 10, 14, 15, 16, 17, 39, 56, 62, 63, 64, 71, 72, 74, 75, 99, 218, 219, 220, 221, 224, 225, 228, 246, 247, 249, 250, 251, 252, 253, 254, 255, 317, 330, 331, 332, 4416, 4445, 4446, 4447, 4448, 4449, 5294, 5295, 5358, 5380, 4464, 6087]), RO = new Set([7, 11, 248, 73]);
  let fn: Fn | null = null, blk: Blk | null = null, mg: Blk['merge'];
  for (let i = 5; i < end;) {
    const w = W(i), n = w >>> 16, op = w & 0xffff, s = i + 1, e = i + n;
    if (!n || e > end) break;
    const a = Array.from({ length: n - 1 }, (_, k) => W(s + k));
    i = e;
    if (op === 5) { names.set(a[0], str(s + 1, e)[0]); continue; }
    if (op === 6) { memb.set(`${a[0]}.${a[1]}`, str(s + 2, e)[0]); continue; }
    if (op === 11) { ext.set(a[0], str(s + 1, e)[0]); continue; }
    if (op === 15) { const [nm, q] = str(s + 2, e); entries.push({ id: a[1], name: nm, model: a[0], iface: a.slice(q - s) }); continue; }
    if (op === 16 || op === 331) { modes.set(a[0], [...(modes.get(a[0]) ?? []), a.slice(1)]); continue; }
    if (op === 17) { caps.add(a[0]); continue; }
    if (op === 71) { let m = deco.get(a[0]); if (!m) deco.set(a[0], (m = new Map())); m.set(a[1], a.slice(2)); continue; }
    if (op === 72) { const k = `${a[0]}.${a[1]}`; let m = mdeco.get(k); if (!m) mdeco.set(k, (m = new Map())); m.set(a[2], a.slice(3)); continue; }
    if (op < 9 || op === 10 || op === 14 || op === 317 || op === 330) continue;
    const only = RO.has(op) || (op >= 19 && op <= 39) || op === 5341 || op === 4472, none = NR.has(op) && !(op >= 19 && op <= 38);
    const ins: Ins = only ? { op, a, res: a[0], ty: 0, arg: a.slice(1) } : none ? { op, a, res: 0, ty: 0, arg: a } : { op, a, ty: a[0], res: a[1], arg: a.slice(2) };
    if (ins.res && ins.ty) resTy.set(ins.res, ins.ty);
    if ((op >= 19 && op <= 39) || op === 5341 || op === 4472) { types.set(a[0], { ...ins, res: a[0], arg: a.slice(1) }); continue; }
    if ((op >= 41 && op <= 52)) { consts.set(ins.res, ins); if (op >= 48) spec.add(ins.res); continue; }
    if (op === 1) { consts.set(ins.res, ins); continue; }
    if (op === 54) { fn = { id: ins.res, type: a[3], ret: a[0], params: [], blocks: new Map(), entry: 0, name: '' }; fns.push(fn); blk = null; continue; }
    if (op === 55) { fn!.params.push(ins); continue; }
    if (op === 56) { fn = null; blk = null; continue; }
    if (op === 59 && !fn) { glob.push(ins); continue; }
    if (!fn) continue;
    if (op === 248) { blk = { id: a[0], phis: [], ins: [], term: null }; fn.blocks.set(a[0], blk); if (!fn.entry) fn.entry = a[0]; mg = undefined; continue; }
    if (!blk) continue;
    if (op === 245) blk.phis.push(ins);
    else if (op === 246) mg = { loop: true, m: a[0], c: a[1] };
    else if (op === 247) mg = { loop: false, m: a[0], c: 0 };
    else if ((op >= 249 && op <= 255) || op === 4416 || op === 5294 || op === 4448 || op === 4449) { blk.term = ins; blk.merge = mg; }
    else if (op === 8 || op === 317) continue;
    else blk.ins.push(ins);
  }
  // ---------- Types ----------
  const T = (t: number) => types.get(t), used = new Map<string, number>(), safe = new Map<number, string>();
  const ident = (id: number, pre = '_'): string => { let s = safe.get(id); if (s) return s; const raw = cutTail(names.get(id) ?? '', '(').replace(/[^\w]/g, '_').replace(/^(\d)/, '_$1').replace(/__+/g, '_'); s = raw && raw !== '_' ? raw : `${pre}${id}`; const k = used.get(s); used.set(s, (k ?? 0) + 1); if (k) s = `${s}_${id}`; safe.set(id, s); return s; };
  const scalar = (t: Ins): string => (t.op === 20 ? 'bool' : t.op === 21 ? `${t.arg[0] === 32 ? '' : t.arg[0] + '_t '}`.replace(/^(\d+)_t $/, (_m, x) => `${t.arg[1] ? 'int' : 'uint'}${x}_t`) || (t.arg[1] ? 'int' : 'uint') : t.op === 22 ? (t.arg[0] === 32 ? 'float' : t.arg[0] === 64 ? 'double' : `float${t.arg[0]}_t`) : '?');
  const vpre = (t: Ins): string => (t.op === 20 ? 'b' : t.op === 21 ? (t.arg[0] === 32 ? (t.arg[1] ? 'i' : 'u') : `${t.arg[1] ? 'i' : 'u'}${t.arg[0]}`) : t.op === 22 ? (t.arg[0] === 64 ? 'd' : t.arg[0] === 16 ? 'f16' : '') : '');
  const cval = (id: number): number => { const c = consts.get(id); return c?.op === 43 || c?.op === 50 ? c.arg[0] : 0; };
  const tn = (t: number, d2 = 0): string => {
    const x = T(t); if (!x || d2 > 12) return `type${t}`;
    switch (x.op) {
      case 19: return 'void'; case 20: case 21: case 22: return scalar(x);
      case 23: return `${vpre(T(x.arg[0])!)}vec${x.arg[1]}`;
      case 24: { const col = T(x.arg[0])!, r = col.arg[1]; return `${T(col.arg[0])!.arg[0] === 64 ? 'd' : ''}mat${x.arg[1]}${x.arg[1] === r ? '' : 'x' + r}`; }
      case 25: { const e = T(x.arg[0]), k = e ? vpre(e) : '', ms = x.arg[4] ? 'MS' : '', arr = x.arg[3] ? 'Array' : '', dim = DIM[x.arg[1]] ?? '2D'; return dim === 'SubpassInput' ? `${k}subpassInput${ms}` : x.arg[5] === 2 ? `${k}image${dim}${ms}${arr}` : `${k}texture${dim}${ms}${arr}`; }
      case 26: return 'sampler';
      case 27: { const im = T(x.arg[0])!, e = T(im.arg[0]); return `${e ? vpre(e) : ''}sampler${DIM[im.arg[1]] ?? '2D'}${im.arg[4] ? 'MS' : ''}${im.arg[3] ? 'Array' : ''}${im.arg[2] === 1 ? 'Shadow' : ''}`; }
      case 28: return `${tn(x.arg[0], d2 + 1)}[${cname(x.arg[1])}]`; case 29: return `${tn(x.arg[0], d2 + 1)}[]`;
      case 30: return ident(t, 'struct_'); case 32: return tn(x.arg[1], d2 + 1); case 5341: return 'accelerationStructureEXT'; case 4472: return 'rayQueryEXT';
      default: return `type${t}`;
    }
  };
  const cname = (id: number): string => (spec.has(id) ? ident(id, 'spec_') : String(cval(id)));
  const declT = (t: number, n: string): string => { let dims = '', x = T(t); while (x && (x.op === 28 || x.op === 29)) { dims += x.op === 28 ? `[${cname(x.arg[1])}]` : '[]'; t = x.arg[0]; x = T(t); } return `${tn(t)} ${n}${dims}`; };
  const mname = (t: number, i: number): string => { const bi = mdeco.get(`${t}.${i}`)?.get(11); if (bi && BUILTIN[bi[0]]) return BUILTIN[bi[0]]; const n = memb.get(`${t}.${i}`)?.replace(/[^\w]/g, '_'); return n || `m${i}`; };
  const fnum = (v: number): string => (Number.isNaN(v) ? '(0.0 / 0.0)' : !Number.isFinite(v) ? (v < 0 ? '-(1.0 / 0.0)' : '(1.0 / 0.0)') : Number.isInteger(v) && Math.abs(v) < 1e15 ? v.toFixed(1) : String(Number(v.toPrecision(8))));
  const constE = (id: number, dep = 0): string => {
    const c = consts.get(id); if (!c) return ident(id);
    if (spec.has(id) && c.op !== 51 && c.op !== 52 && dep >= 0) return ident(id, 'spec_');
    const t = T(c.ty);
    switch (c.op) {
      case 41: case 48: return 'true'; case 42: case 49: return 'false';
      case 43: case 50: { const dv = new DataView(new ArrayBuffer(8)); dv.setUint32(0, c.arg[0], true); if (c.arg[1] !== undefined) dv.setUint32(4, c.arg[1], true); if (t?.op === 22) { if (t.arg[0] === 64) return fnum(dv.getFloat64(0, true)) + 'lf'; if (t.arg[0] === 16) { const h = c.arg[0] & 0xffff, e = (h >> 10) & 31, m = h & 1023; return fnum((h & 0x8000 ? -1 : 1) * (e ? 2 ** (e - 15) * (1 + m / 1024) : 2 ** -14 * (m / 1024))); } return fnum(dv.getFloat32(0, true)); } if (t?.op === 21) { if (t.arg[0] === 64) return t.arg[1] ? `${dv.getBigInt64(0, true)}l` : `${dv.getBigUint64(0, true)}ul`; return t.arg[1] ? String(c.arg[0] | 0) : `${c.arg[0]}u`; } return String(c.arg[0]); }
      case 44: case 51: { const l = c.arg.map((x) => constE(x, dep + 1)), same = l.length > 1 && l.every((x) => x === l[0]) && t?.op === 23; return `${tn(c.ty)}${t?.op === 28 ? '' : ''}(${same ? l[0] : l.join(', ')})`; }
      case 46: return t?.op === 20 ? 'false' : t?.op === 22 ? '0.0' : t?.op === 21 ? (t.arg[1] ? '0' : '0u') : t?.op === 23 ? `${tn(c.ty)}(0)` : `${tn(c.ty)}(0)`;
      case 1: return `${tn(c.ty)}(0) /* undefined */`;
      case 52: return `spec(${c.arg.slice(1).map((x) => constE(x, dep + 1)).join(', ')})`;
      default: return ident(id);
    }
  };
  const out: string[] = [], line = (n: number, s: string) => out.push('    '.repeat(n) + s);
  // ---------- Declarations ----------
  const ent = entries.find((x) => !opts.entry || x.name === opts.entry) ?? entries[0];
  for (const q of modes.get(ent?.id ?? 0) ?? []) { const k = MODES[q[0]]; if (q[0] === 17) line(0, `layout(local_size_x = ${q[1]}, local_size_y = ${q[2]}, local_size_z = ${q[3]}) in;`); else if (k) line(0, `layout(${k}${q.length > 1 ? ` = ${q.slice(1).join(', ')}` : ''}) ${/^(points|line_strip|triangle_strip|max_vertices|max_primitives)$/.test(k) && q[0] > 25 ? 'out' : q[0] >= 5270 ? 'out' : 'in'};`); }
  if (out.length) out.push('');
  for (const id of spec) { const c = consts.get(id)!, sp = deco.get(id)?.get(1); if (c.op === 51 || c.op === 52) continue; line(0, `${sp ? `layout(constant_id = ${sp[0]}) ` : ''}const ${tn(c.ty)} ${ident(id, 'spec_')} = ${constE(id, -1)};`); }
  const blockTypes = new Set<number>();
  for (const g of glob) { let t = T(T(g.ty)?.arg[1] ?? 0); while (t && (t.op === 28 || t.op === 29)) t = T(t.arg[0]); if (t?.op === 30 && (deco.get(t.res)?.has(2) || deco.get(t.res)?.has(3))) blockTypes.add(t.res); }
  const structs = [...types.values()].filter((t) => t.op === 30);
  for (const s of structs) if (!blockTypes.has(s.res) && s.arg.length) { line(0, `struct ${ident(s.res, 'struct_')} {`); s.arg.forEach((m, i) => line(1, `${declT(m, mname(s.res, i))};`)); line(0, '};'); }
  const builtinVar = new Map<number, string>(), flat = new Set<number>();
  for (const g of glob) {
    const pt = T(g.ty); if (!pt) continue;
    const t0 = pt.arg[1], sc = g.arg[0], dm = deco.get(g.res) ?? new Map<number, number[]>(), bi = dm.get(11);
    if (bi && BUILTIN[bi[0]]) { builtinVar.set(g.res, BUILTIN[bi[0]]); continue; }
    let base = t0, dims = '';
    for (let x = T(base); x && (x.op === 28 || x.op === 29); x = T(base)) { dims += x.op === 28 ? `[${cname(x.arg[1])}]` : '[]'; base = x.arg[0]; }
    const st = T(base), isBlock = blockTypes.has(base), anyBi = st?.op === 30 && st.arg.some((_m, i) => mdeco.get(`${base}.${i}`)?.has(11));
    if (anyBi && isBlock) { if (!dims) flat.add(g.res); else builtinVar.set(g.res, sc === 1 ? 'gl_in' : sc === 3 ? 'gl_out' : ident(g.res)); continue; }
    const q = [dm.has(34) && sc !== 9 ? `set = ${dm.get(34)![0]}` : '', dm.has(33) ? `binding = ${dm.get(33)![0]}` : '', dm.has(30) ? `location = ${dm.get(30)![0]}` : '', dm.has(31) ? `component = ${dm.get(31)![0]}` : '', dm.has(43) ? `input_attachment_index = ${dm.get(43)![0]}` : '', sc === 9 ? 'push_constant' : '', isBlock && (sc === 2 && !deco.get(base)?.has(3)) ? 'std140' : isBlock && (sc === 12 || deco.get(base)?.has(3)) ? 'std430' : ''].filter(Boolean), im = st?.op === 25 && st.arg[5] === 2 ? st : null;
    const FMT: Record<number, string> = { 1: 'rgba32f', 2: 'rgba16f', 3: 'r32f', 4: 'rgba8', 5: 'rgba8_snorm', 6: 'rg32f', 7: 'rg16f', 8: 'r11f_g11f_b10f', 9: 'r16f', 10: 'rgba16', 11: 'rgb10_a2', 13: 'rg8', 15: 'r8', 21: 'rgba32i', 24: 'r32i', 30: 'rgba32ui', 33: 'r32ui' };
    if (im && FMT[im.arg[6]]) q.push(FMT[im.arg[6]]);
    const lay = q.length ? `layout(${q.join(', ')}) ` : '', mod = `${dm.has(14) ? 'flat ' : ''}${dm.has(13) ? 'noperspective ' : ''}${dm.has(16) ? 'centroid ' : ''}${dm.has(15) ? 'patch ' : ''}${dm.has(24) && (sc === 12 || im) ? 'readonly ' : ''}${dm.has(25) && (sc === 12 || im) ? 'writeonly ' : ''}`;
    const SC: Record<number, string> = { 0: 'uniform', 1: 'in', 2: deco.get(base)?.has(3) ? 'buffer' : 'uniform', 3: 'out', 4: 'shared', 9: 'uniform', 12: 'buffer', 5328: 'callableDataEXT', 5329: 'callableDataInEXT', 5338: 'rayPayloadEXT', 5339: 'hitAttributeEXT', 5342: 'rayPayloadInEXT', 5343: 'shaderRecordEXT buffer', 5402: 'taskPayloadSharedEXT' };
    const kw = SC[sc] ?? '', init = g.arg[1] ? ` = ${constE(g.arg[1])}` : '';
    if (isBlock && st) { const nm = names.get(g.res) ? ident(g.res) : ''; if (!nm) flat.add(g.res); line(0, `${lay}${mod}${kw} ${ident(base, 'block_')} {`); st.arg.forEach((m, i) => { const o = mdeco.get(`${base}.${i}`), ro = o?.has(24) ? 'readonly ' : ''; line(1, `${ro}${declT(m, mname(base, i))};`); }); line(0, `}${nm ? ' ' + nm + dims : ''};`); }
    else line(0, `${lay}${mod}${kw ? kw + ' ' : ''}${tn(base)} ${ident(g.res)}${dims}${init};`);
  }
  out.push('');
  // ---------- Functions ----------
  const entryName = (f: Fn): string => (entries.some((x) => x.id === f.id) ? (entries.length === 1 ? 'main' : entries.find((x) => x.id === f.id)!.name) : ident(f.id, 'function_'));
  for (const f of fns) f.name = entryName(f);
  const order = [...fns].sort((x, y) => Number(entries.some((e) => e.id === x.id)) - Number(entries.some((e) => e.id === y.id)));
  for (const f of order) {
    if (!f.blocks.size) { line(0, `${tn(f.ret)} ${f.name}(${f.params.map((p) => tn(p.ty)).join(', ')});`); continue; }
    const uses = new Map<number, number>(), bump = (x: number) => uses.set(x, (uses.get(x) ?? 0) + 1);
    for (const k of f.blocks.values()) { for (const p of k.phis) p.arg.forEach((x, i) => { if (!(i & 1)) bump(x); }); for (const q of k.ins) q.arg.forEach((x) => bump(x)); if (k.term) k.term.arg.forEach((x) => bump(x)); }
    const E = new Map<number, { e: string; p: number; mem: boolean }>(), decl: string[] = [], pend = new Set<number>(), bodyStart = out.length;
    const ptrVar = (id: number): string | null => builtinVar.get(id) ?? (flat.has(id) ? '' : null);
    const ex = (id: number): { e: string; p: number; mem: boolean } => { const x = E.get(id); if (x) { pend.delete(id); return x; } if (consts.has(id)) { const s = constE(id); return { e: s, p: /^-/.test(s) ? P.un : P.atom, mem: false }; } const v = ptrVar(id); return { e: v ?? ident(id), p: P.atom, mem: false }; };
    const w = (id: number, p: number): string => { const x = ex(id); return x.p < p ? `(${x.e})` : x.e; };
    let depth = 1;
    const st = (s: string) => line(depth, s);
    const temp = (id: number, s: string) => { const n = ident(id); st(`${declT(resTy.get(id)!, n)} = ${s};`); E.set(id, { e: n, p: P.atom, mem: false }); };
    const flush = (memOnly: boolean) => { for (const id of [...pend]) { const x = E.get(id); if (!x || (memOnly && !x.mem)) continue; pend.delete(id); temp(id, x.e); } };
    const set = (id: number, e: string, p: number, mem = false) => { const n = uses.get(id) ?? 0; if (!n && !mem) return; if (n > 1 && p < P.atom && !/^[\w.]+$/.test(e)) { temp(id, e); return; } E.set(id, { e, p, mem }); if (mem) pend.add(id); };
    const isVec = (t: number) => T(t)?.op === 23, swz = 'xyzw';
    const chain = (base: string, t0: number, idx: number[], literal: boolean): string => {
      let s = base, t = t0;
      for (const ix of idx) {
        const x = T(t), k = literal ? ix : cval(ix), isC = literal || consts.get(ix)?.op === 43;
        if (x?.op === 30) { const nm = mname(t, k); s = s ? `${s}.${nm}` : nm; t = x.arg[k]; }
        else if (x?.op === 23 && isC && k < 4) { s += `.${swz[k]}`; t = x.arg[0]; }
        else { s += `[${literal ? ix : ex(ix).e}]`; t = x?.arg[0] ?? 0; }
      }
      return s;
    };
    const bin = (q: Ins, o: string, p: number) => set(q.res, `${w(q.arg[0], p)} ${o} ${w(q.arg[1], p + 1)}`, p, ex2(q));
    const ex2 = (q: Ins): boolean => q.arg.some((x) => E.get(x)?.mem);
    const call = (q: Ins, n: string, args: number[]) => set(q.res, `${n}(${args.map((x) => ex(x).e).join(', ')})`, P.post, args.some((x) => E.get(x)?.mem));
    const cmp = (q: Ins, o: string, fnm: string, p = P.rel) => { if (isVec(resTy.get(q.arg[0]) ?? consts.get(q.arg[0])?.ty ?? 0)) call(q, fnm, q.arg); else bin(q, o, p); };
    const imgOps = (q: Ins, at: number): { bias?: string; lod?: string; grad?: string; off?: string; sample?: string; comp?: string } => { const r: any = {}; if (q.arg.length <= at) return r; const m = q.arg[at]; let k = at + 1; if (m & 1) r.bias = ex(q.arg[k++]).e; if (m & 2) r.lod = ex(q.arg[k++]).e; if (m & 4) r.grad = `${ex(q.arg[k++]).e}, ${ex(q.arg[k++]).e}`; if (m & 8) r.off = ex(q.arg[k++]).e; if (m & 16) r.off = ex(q.arg[k++]).e; if (m & 32) r.off = ex(q.arg[k++]).e; if (m & 64) r.sample = ex(q.arg[k++]).e; return r; };
    const tex = (q: Ins, base: string, args: string[], at: number) => { const o = imgOps(q, at); let n = base; const l = [...args]; if (o.lod !== undefined) { n += 'Lod'; l.push(o.lod); } if (o.grad) { n += 'Grad'; l.push(o.grad); } if (o.off) { n += 'Offset'; l.push(o.off); } if (o.bias) l.push(o.bias); set(q.res, `${n}(${l.join(', ')})`, P.post, true); };
    const emitIns = (q: Ins): void => {
      const a = q.arg;
      switch (q.op) {
        case 59: { const n = ident(q.res), t = T(q.ty)!.arg[1]; line(1, `${declT(t, n)}${a[1] ? ` = ${constE(a[1])}` : ''};`); return; }
        case 61: { const p = ex(a[0]), t = T(q.ty); set(q.res, p.e, p.p, !(t && [25, 26, 27, 5341].includes(t.op))); return; }
        case 62: { const v = ex(a[1]).e, p = ex(a[0]).e; flush(true); const m = v.startsWith(p + ' ') ? v.slice(p.length + 1).match(/^([-+*\/%&|^]|<<|>>) (.+)$/) : null; if (m && !/ [-+*\/%&|^<>=?] /.test(m[2]) && /^[\w.\[\]]+$/.test(p)) st(`${p} ${m[1]}= ${m[2]};`); else st(`${p} = ${v};`); return; }
        case 63: flush(true); st(`${ex(a[0]).e} = ${ex(a[1]).e};`); return;
        case 65: case 66: case 67: { const bp = resTy.get(a[0]) ?? glob.find((g) => g.res === a[0])?.ty ?? f.params.find((x) => x.res === a[0])?.ty ?? 0, idx = q.op === 67 ? a.slice(2) : a.slice(1), bt = T(bp)?.arg[1] ?? 0, v = ptrVar(a[0]); E.set(q.res, { e: chain(v ?? ex(a[0]).e, bt, idx, false), p: P.post, mem: false }); return; }
        case 68: set(q.res, `${chain(ex(a[0]).e, T(resTy.get(a[0]) ?? 0)?.arg[1] ?? 0, [], false)}.${mname(T(resTy.get(a[0]) ?? 0)?.arg[1] ?? 0, a[1])}.length()`, P.post); return;
        case 57: { const n = fns.find((x) => x.id === a[0])?.name ?? ident(a[0]), s = `${n}(${a.slice(1).map((x) => ex(x).e).join(', ')})`; flush(true); if (T(q.ty)?.op === 19) st(`${s};`); else if (!uses.get(q.res)) st(`${s};`); else temp(q.res, s); return; }
        case 12: { const set_ = ext.get(a[0]) ?? '', n = /^GLSL/.test(set_) ? EXT[a[1]] ?? `ext${a[1]}` : `${set_.replace(/\W/g, '_')}_${a[1]}`; if (/NonSemantic/.test(set_)) return; call(q, n, a.slice(2)); return; }
        case 77: set(q.res, `${w(a[0], P.post)}[${ex(a[1]).e}]`, P.post, ex2(q)); return;
        case 78: { temp(q.res, ex(a[0]).e); st(`${ident(q.res)}[${ex(a[2]).e}] = ${ex(a[1]).e};`); return; }
        case 79: { const n1 = T(resTy.get(a[0]) ?? consts.get(a[0])?.ty ?? 0)?.arg[1] ?? 4, ix = a.slice(2), A = ix.filter((x) => x < n1), B = ix.filter((x) => x >= n1 && x !== 0xffffffff); if (a[0] === a[1] || !B.length) { set(q.res, `${w(a[0], P.post)}.${ix.map((x) => swz[x % n1]).join('')}`, P.post, ex2(q)); return; } if (!A.length) { set(q.res, `${w(a[1], P.post)}.${ix.map((x) => swz[x - n1]).join('')}`, P.post, ex2(q)); return; } const parts: string[] = []; let k = 0; while (k < ix.length) { const first = ix[k] < n1, src = first ? a[0] : a[1]; let s = ''; while (k < ix.length && (ix[k] < n1) === first) s += swz[first ? ix[k++] : ix[k++] - n1]; parts.push(`${w(src, P.post)}.${s}`); } set(q.res, `${tn(q.ty)}(${parts.join(', ')})`, P.post, ex2(q)); return; }
        case 80: { const t = T(q.ty); set(q.res, `${tn(q.ty)}(${a.map((x) => ex(x).e).join(', ')})`, P.post, ex2(q)); void t; return; }
        case 81: set(q.res, chain(w(a[0], P.post), resTy.get(a[0]) ?? consts.get(a[0])?.ty ?? 0, a.slice(1), true), P.post, ex2(q)); return;
        case 82: { const s = ex(a[1]).e, v = ex(a[0]).e; temp(q.res, s); st(`${chain(ident(q.res), q.ty, a.slice(2), true)} = ${v};`); return; }
        case 83: case 400: { const x = ex(a[0]); set(q.res, x.e, x.p, x.mem); return; }
        case 84: call(q, 'transpose', a); return;
        case 86: { const t = T(q.ty); set(q.res, `${tn(q.ty)}(${a.map((x) => ex(x).e).join(', ')})`, P.post); void t; return; }
        case 87: tex(q, 'texture', [ex(a[0]).e, ex(a[1]).e], 2); return; case 88: tex(q, 'texture', [ex(a[0]).e, ex(a[1]).e], 2); return;
        case 89: case 90: tex(q, 'texture', [ex(a[0]).e, `vec${(T(resTy.get(a[1]) ?? 0)?.arg[1] ?? 1) + 1}(${ex(a[1]).e}, ${ex(a[2]).e})`], 3); return;
        case 91: case 92: tex(q, 'textureProj', [ex(a[0]).e, ex(a[1]).e], 2); return; case 93: case 94: tex(q, 'textureProj', [ex(a[0]).e, `vec4(${ex(a[1]).e}, ${ex(a[2]).e})`], 3); return;
        case 95: { const o = imgOps(q, 2); set(q.res, `texelFetch${o.off ? 'Offset' : ''}(${[ex(a[0]).e, ex(a[1]).e, o.lod ?? o.sample ?? '0', ...(o.off ? [o.off] : [])].join(', ')})`, P.post, true); return; }
        case 96: tex(q, 'textureGather', [ex(a[0]).e, ex(a[1]).e, ex(a[2]).e], 3); return; case 97: tex(q, 'textureGather', [ex(a[0]).e, ex(a[1]).e, ex(a[2]).e], 3); return;
        case 98: { const sp = T(resTy.get(a[0]) ?? 0)?.arg[1] === 6, o = imgOps(q, 2); set(q.res, sp ? `subpassLoad(${ex(a[0]).e}${o.sample ? ', ' + o.sample : ''})` : `imageLoad(${[ex(a[0]).e, ex(a[1]).e, ...(o.sample ? [o.sample] : [])].join(', ')})`, P.post, true); return; }
        case 99: { const s = `imageStore(${a.slice(0, 3).map((x) => ex(x).e).join(', ')});`; flush(true); st(s); return; }
        case 100: { const x = ex(a[0]); set(q.res, x.e, x.p); return; }
        case 103: set(q.res, `${T(resTy.get(a[0]) ?? 0)?.arg[5] === 2 ? 'imageSize' : 'textureSize'}(${a.map((x) => ex(x).e).join(', ')})`, P.post); return; case 104: set(q.res, `${T(resTy.get(a[0]) ?? 0)?.arg[5] === 2 ? 'imageSize' : 'textureSize'}(${ex(a[0]).e})`, P.post); return; case 105: call(q, 'textureQueryLod', a); return; case 106: call(q, 'textureQueryLevels', a); return; case 107: call(q, 'textureSamples', a); return;
        case 109: case 110: case 111: case 112: case 113: case 114: case 115: call(q, tn(q.ty), a); return;
        case 116: call(q, 'quantizeToF16', a); return;
        case 124: { const s = T(resTy.get(a[0]) ?? consts.get(a[0])?.ty ?? 0), e = (t?: Ins) => (t?.op === 23 ? T(t.arg[0]) : t), f1 = e(s), f2 = e(T(q.ty)); if (f1?.op === 22 && f2?.op === 21) call(q, f2.arg[1] ? 'floatBitsToInt' : 'floatBitsToUint', a); else if (f1?.op === 21 && f2?.op === 22) call(q, f1.arg[1] ? 'intBitsToFloat' : 'uintBitsToFloat', a); else call(q, tn(q.ty), a); return; }
        case 126: case 127: set(q.res, `-${w(a[0], P.un)}`, P.un, ex2(q)); return;
        case 128: case 129: bin(q, '+', P.add); return; case 130: case 131: bin(q, '-', P.add); return; case 132: case 133: bin(q, '*', P.mul); return; case 134: case 135: case 136: bin(q, '/', P.mul); return; case 137: case 138: case 139: bin(q, '%', P.mul); return; case 140: call(q, 'rem', a); return; case 141: call(q, 'mod', a); return;
        case 142: case 143: case 144: case 145: case 146: bin(q, '*', P.mul); return; case 147: call(q, 'outerProduct', a); return; case 148: call(q, 'dot', a); return;
        case 149: call(q, 'uaddCarry', a); return; case 150: call(q, 'usubBorrow', a); return; case 151: call(q, 'umulExtended', a); return; case 152: call(q, 'imulExtended', a); return;
        case 154: call(q, 'any', a); return; case 155: call(q, 'all', a); return; case 156: call(q, 'isnan', a); return; case 157: call(q, 'isinf', a); return;
        case 164: case 170: case 180: case 181: cmp(q, '==', 'equal', P.eq); return; case 165: case 171: case 182: case 183: cmp(q, '!=', 'notEqual', P.eq); return;
        case 166: bin(q, '||', P.lor); return; case 167: bin(q, '&&', P.land); return; case 168: if (isVec(q.ty)) call(q, 'not', a); else set(q.res, `!${w(a[0], P.un)}`, P.un, ex2(q)); return;
        case 169: if (isVec(resTy.get(a[0]) ?? 0)) set(q.res, `mix(${ex(a[2]).e}, ${ex(a[1]).e}, ${ex(a[0]).e})`, P.post, ex2(q)); else set(q.res, `${w(a[0], P.tern + 1)} ? ${w(a[1], P.tern + 1)} : ${w(a[2], P.tern)}`, P.tern, ex2(q)); return;
        case 172: case 173: case 186: case 187: cmp(q, '>', 'greaterThan'); return; case 174: case 175: case 190: case 191: cmp(q, '>=', 'greaterThanEqual'); return; case 176: case 177: case 184: case 185: cmp(q, '<', 'lessThan'); return; case 178: case 179: case 188: case 189: cmp(q, '<=', 'lessThanEqual'); return;
        case 194: case 195: bin(q, '>>', P.sh); return; case 196: bin(q, '<<', P.sh); return; case 197: bin(q, '|', P.or); return; case 198: bin(q, '^', P.xor); return; case 199: bin(q, '&', P.and); return; case 200: set(q.res, `~${w(a[0], P.un)}`, P.un, ex2(q)); return;
        case 201: call(q, 'bitfieldInsert', a); return; case 202: case 203: call(q, 'bitfieldExtract', a); return; case 204: call(q, 'bitfieldReverse', a); return; case 205: call(q, 'bitCount', a); return;
        case 207: call(q, 'dFdx', a); return; case 208: call(q, 'dFdy', a); return; case 209: call(q, 'fwidth', a); return; case 210: call(q, 'dFdxFine', a); return; case 211: call(q, 'dFdyFine', a); return; case 212: call(q, 'fwidthFine', a); return; case 213: call(q, 'dFdxCoarse', a); return; case 214: call(q, 'dFdyCoarse', a); return; case 215: call(q, 'fwidthCoarse', a); return;
        case 218: flush(true); st('EmitVertex();'); return; case 219: flush(true); st('EndPrimitive();'); return;
        case 224: flush(true); st('barrier();'); return; case 225: flush(true); st('memoryBarrier();'); return;
        case 227: set(q.res, `atomicLoad(${ex(a[0]).e})`, P.post, true); return; case 228: flush(true); st(`atomicStore(${ex(a[0]).e}, ${ex(a[3]).e});`); return;
        case 229: case 230: case 232: case 233: case 234: case 235: case 236: case 237: case 238: case 239: case 240: case 241: case 242: { flush(true); const img = q.arg[0] !== undefined && E.get(a[0])?.e.startsWith('\u0001'), pre = img ? 'imageAtomic' : 'atomic', ptr = E.get(a[0])?.e.replace('\u0001', '') ?? ex(a[0]).e, vals = q.op === 230 ? [ex(a[5]).e, ex(a[4]).e] : q.op === 232 ? ['1'] : q.op === 233 ? ['-1'] : q.op === 235 ? [`-${w(a[3], P.un)}`] : [ex(a[3]).e], s = `${pre}${ATOM[q.op] ?? 'Add'}(${[ptr, ...vals].join(', ')})`; if (uses.get(q.res)) temp(q.res, s); else st(`${s};`); return; }
        case 60: E.set(q.res, { e: `\u0001${ex(a[0]).e}, ${ex(a[1]).e}`, p: P.atom, mem: false }); return;
        case 4445: flush(true); st(`traceRayEXT(${a.map((x) => ex(x).e).join(', ')});`); return; case 4446: flush(true); st(`executeCallableEXT(${a.map((x) => ex(x).e).join(', ')});`); return; case 5295: flush(true); st(`SetMeshOutputsEXT(${a.map((x) => ex(x).e).join(', ')});`); return; case 5358: flush(true); st(`writePackedPrimitiveIndices4x8NV(${a.map((x) => ex(x).e).join(', ')});`); return; case 5380: flush(true); st('demote;'); return;
        case 333: call(q, 'subgroupElect', []); return; case 334: call(q, 'subgroupAll', a.slice(1)); return; case 335: call(q, 'subgroupAny', a.slice(1)); return; case 337: call(q, 'subgroupBroadcast', a.slice(1)); return; case 349: case 350: call(q, 'subgroupAdd', a.slice(2)); return; case 351: case 352: call(q, 'subgroupMul', a.slice(2)); return;
        default: { const s = `Op${q.op}(${a.map((x) => ex(x).e).join(', ')})`; if (q.res && resTy.get(q.res)) { if (uses.get(q.res)) { flush(true); temp(q.res, s); } } else { flush(true); st(`${s};`); } }
      }
    };
    // ---------- Structure ----------
    const phiOf = new Map<number, Ins[]>(), hoisted = new Set<number>();
    for (const k of f.blocks.values()) { phiOf.set(k.id, k.phis); for (const p of k.phis) { const n = ident(p.res); decl.push(`${declT(p.ty, n)};`); E.set(p.res, { e: n, p: P.atom, mem: false }); hoisted.add(p.res); } }
    const phi = (from: number, to: number) => { const l = (phiOf.get(to) ?? []).map((p) => { for (let i = 0; i + 1 < p.arg.length; i += 2) if (p.arg[i + 1] === from) return { n: ident(p.res), v: p.arg[i] }; return null; }).filter((x): x is { n: string; v: number } => !!x && ex(x.v).e !== x.n); const ns = new Set(l.map((x) => x.n)); if (l.length > 1 && l.some((x) => [...ns].some((n) => n !== x.n && new RegExp(`\\b${n}\\b`).test(ex(x.v).e)))) { const tmp = l.map((x, i) => { const t = `${x.n}_next`; st(`${declT((phiOf.get(to)!).find((p) => ident(p.res) === x.n)!.ty, t)} = ${ex(x.v).e};`); void i; return t; }); l.forEach((x, i) => st(`${x.n} = ${tmp[i]};`)); } else for (const x of l) st(`${x.n} = ${ex(x.v).e};`); };
    interface Loop { head: number; m: number; c: number }
    const done = new Set<number>();
    let guard = 0;
    const jump = (from: number, to: number, stop: number, loop: Loop | null, sw: number): boolean => { // returns true if a jump was written
      phi(from, to);
      if (to === stop) return true;
      if (loop && to === loop.m) { st('break;'); return true; }
      if (loop && to === loop.c) { const k = f.blocks.get(to); if (k && stop !== loop.c && k.id !== loop.head) { emitInline(k, loop); } st('continue;'); return true; }
      if (loop && to === loop.head) { st('continue;'); return true; }
      if (sw && to === sw) { st('break;'); return true; }
      return false;
    };
    /** Continue block of a loop, copied before “continue”. */
    const emitInline = (k: Blk, loop: Loop) => { if (guard++ > 4000) return; for (const q of k.ins) emitIns(q); if (k.term?.op === 249) phi(k.id, k.term.arg[0]); void loop; };
    const seq = (id: number, stop: number, loop: Loop | null, sw: number): void => {
      let cur = id;
      for (;;) {
        if (cur === stop || guard++ > 20000) return;
        const k = f.blocks.get(cur);
        if (!k) return;
        if (done.has(cur)) { st(`// continued: block ${cur} already written`); return; }
        if (k.merge?.loop && !(loop && loop.head === cur)) { // loop
          const L: Loop = { head: cur, m: k.merge.m, c: k.merge.c }, n0 = out.length;
          flush(false);
          st('for (;;) {'); depth++;
          seq(cur, -1, L, 0);
          depth--; st('}');
          // for (;;) { if (!(c)) break; … } → while
          const head = out[n0 + 1]?.trim(), m = head?.match(/^if \((.*)\) \{$/);
          if (m && out[n0 + 2]?.trim() === 'break;' && out[n0 + 3]?.trim() === '}') { const cm = m[1].match(/^([^=<>!&|?]+) (==|!=|<|<=|>|>=) ([^=<>!&|?]+)$/), c = cm ? `${cm[1]} ${({ '==': '!=', '!=': '==', '<': '>=', '<=': '>', '>': '<=', '>=': '<' } as any)[cm[2]]} ${cm[3]}` : /^!\([^()]*\)$/.test(m[1]) ? m[1].slice(2, -1) : /^!\w+$/.test(m[1]) ? m[1].slice(1) : `!(${m[1]})`; out[n0] = out[n0].replace('for (;;)', `while (${c})`); out.splice(n0 + 1, 3); }
          const last = out.length - 2; if (out[last]?.trim() === 'continue;') out.splice(last, 1);
          cur = L.m;
          if (loop && (cur === loop.m || cur === loop.c)) { jump(L.head, cur, stop, loop, sw); return; }
          continue;
        }
        done.add(cur);
        for (const q of k.ins) emitIns(q);
        const t = k.term;
        if (!t) return;
        switch (t.op) {
          case 253: st(out[out.length - 1]?.trim() === 'return;' ? '' : 'return;'); return;
          case 254: st(`return ${ex(t.arg[0]).e};`); return;
          case 252: case 4416: st('discard;'); return; case 255: return; case 5294: flush(true); st(`EmitMeshTasksEXT(${t.arg.map((x) => ex(x).e).join(', ')});`); return; case 4448: st('ignoreIntersectionEXT;'); return; case 4449: st('terminateRayEXT;'); return;
          case 249: { const to = t.arg[0]; flush(false); if (jump(cur, to, stop, loop, sw)) return; cur = to; continue; }
          case 250: {
            const [c, A, B] = t.arg, cond = ex(c), m = k.merge && !k.merge.loop ? k.merge.m : 0;
            flush(false);
            const neg = (s: { e: string; p: number }): string => { const q = s.e.match(/^([\w.\[\]()]+) (==|!=|<|<=|>|>=) ([\w.\[\]()-]+)$/); if (q) return `${q[1]} ${({ '==': '!=', '!=': '==', '<': '>=', '<=': '>', '>': '<=', '>=': '<' } as any)[q[2]]} ${q[3]}`; return /^!\w/.test(s.e) ? s.e.slice(1) : s.p < P.un ? `!(${s.e})` : `!${s.e}`; };
            const isExit = (x: number) => x === stop || (loop && (x === loop.m || x === loop.c || x === loop.head)) || (!!sw && x === sw);
            if (m) {
              const thenEmpty = A === m && !(phiOf.get(m) ?? []).length, elseEmpty = B === m && !(phiOf.get(m) ?? []).length;
              if (thenEmpty) { st(`if (${neg(cond)}) {`); depth++; seq2(cur, B, m, loop, sw); depth--; st('}'); }
              else { st(`if (${cond.e}) {`); depth++; seq2(cur, A, m, loop, sw); depth--; if (!elseEmpty) { const n1 = out.length; st('} else {'); depth++; const n2 = out.length; seq2(cur, B, m, loop, sw); depth--; if (out.length === n2) out.splice(n1, 1); } st('}'); }
              if (loop && m === loop.c && stop !== m) { jump(-1, m, stop, loop, sw); return; }
              cur = m; continue;
            }
            if (isExit(A) && isExit(B)) { st(`if (${cond.e}) {`); depth++; jump(cur, A, stop, loop, sw); depth--; st('}'); jump(cur, B, stop, loop, sw); return; }
            if (isExit(A)) { st(`if (${cond.e}) {`); depth++; jump(cur, A, stop, loop, sw); depth--; st('}'); phi(cur, B); cur = B; continue; }
            if (isExit(B)) { st(`if (${neg(cond)}) {`); depth++; jump(cur, B, stop, loop, sw); depth--; st('}'); phi(cur, A); cur = A; continue; }
            st(`if (${cond.e}) {`); depth++; seq2(cur, A, stop, loop, sw); depth--; st('} else {'); depth++; seq2(cur, B, stop, loop, sw); depth--; st('}'); return;
          }
          case 251: {
            const sel = t.arg[0], def = t.arg[1], m = k.merge?.m ?? stop, groups = new Map<number, string[]>(), ty = T(resTy.get(sel) ?? 0);
            flush(false);
            for (let i = 2; i + 1 < t.arg.length; i += 2) groups.set(t.arg[i + 1], [...(groups.get(t.arg[i + 1]) ?? []), ty?.arg[1] ? String(t.arg[i] | 0) : `${t.arg[i]}u`]);
            st(`switch (${ex(sel).e}) {`); depth++;
            const list = [...groups]; if (!groups.has(def) && def !== m) list.push([def, []]);
            list.forEach(([to, labels], i) => { for (const l of labels) st(`case ${l}:`); if (to === def) st('default:'); depth++; if (to === m) { phi(cur, m); st('break;'); } else { phi(cur, to); const nextCase = list[i + 1]?.[0] ?? -2; const n0 = out.length; seq(to, m, loop, m); const lastL = out[out.length - 1]?.trim() ?? ''; void nextCase; if (out.length === n0 || !/^(break|return|continue|discard)\b/.test(lastL)) st('break;'); } depth--; });
            if (def === m && (phiOf.get(m) ?? []).length) { st('default:'); depth++; phi(cur, m); st('break;'); depth--; }
            depth--; st('}');
            if (loop && m === loop.c) { jump(-1, m, stop, loop, sw); return; }
            cur = m; continue;
          }
          default: return;
        }
      }
    };
    const seq2 = (from: number, to: number, stop: number, loop: Loop | null, sw: number) => { if (jump(from, to, stop, loop, sw)) return; seq(to, stop, loop, sw); };
    const params = f.params.map((p) => { const t = T(p.ty), ptr = t?.op === 32; return `${ptr ? 'inout ' : ''}${declT(ptr ? t!.arg[1] : p.ty, ident(p.res))}`; });
    line(0, `${tn(f.ret)} ${f.name}(${params.join(', ')})`); line(0, '{');
    const at = out.length;
    seq(f.entry, -1, null, 0);
    for (const x of decl) if (new RegExp(`\\b${x.replace(/^.* (\w+)(\[.*)?;$/, '$1')}\\b`).test(out.slice(at).join('\n'))) out.splice(at, 0, `    ${x}`);
    if (out[out.length - 1]?.trim() === 'return;') out.pop();
    while (out[out.length - 1] === '    '.repeat(1)) out.pop();
    line(0, '}'); out.push('');
    void bodyStart;
  }
  return out.filter((l, i, a) => !(l.trim() === '' && a[i - 1]?.trim() === '')).join('\n').replace(/\u0001/g, '');
}
