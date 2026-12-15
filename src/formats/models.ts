// AI and machine-learning models: one reader per format, one common shape (overview, tensors, layers, code carried by
// the model). Nothing is ever run: the weights are only described, and the code a model carries is shown as source.
import { gunzipSync, inflateSync } from 'node:zlib';
import { cutList, cutText, plural, topCounts } from '../util/cut.ts';
import { Fb, hdf5 } from './tables.ts';
import { npy, tflite } from './datafiles.ts';
import { parseGguf, parseSafetensors } from './misc.ts';
import { parseMsgpack } from './serial.ts';
import { CORE, EMPTY, isTfNode, Pb } from './modelkind.ts';
import { judge, picklePlain, pickles, pickleTensors, isTorchLegacy, codesOf, type TensorRow } from './pickle.ts';
import { marshalSource } from '../managed/pyguess.ts';

export interface Layer { name: string; type: string; inputs?: string; outputs?: string; details?: string }
export interface ModelRead {
  /** Overview: format, architecture, inputs, outputs… */
  info: any;
  tensors?: TensorRow[]; layers?: Layer[];
  /** Source or rebuilt source of the code carried by the model. */
  code?: { name: string; text: string }[];
  /** What loading this model can do besides computing. */
  risks?: string[];
  notes?: string[];
}
export interface FileOf { path: string; size: number; read: () => Buffer }

// ---------- Text Protobuf ----------
type Txt = { k: string; v: string | Txt[] }[];
/** Text form of a Protobuf message: a tree of names and values, with the count of what could not be read. */
export function textProto(s: string): { tree: Txt; errors: number } {
  const re = /#[^\n]*|"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*'|[{}<>[\]:,;]|[^\s{}<>[\]:,;"'#]+/g, root: Txt = [], stack: Txt[] = [root];
  let key = '', errors = 0, m: RegExpExecArray | null, colon = false;
  while ((m = re.exec(s))) {
    const t = m[0], top = stack[stack.length - 1];
    if (t[0] === '#' || t === ',' || t === ';') continue;
    if (t === ':') { colon = true; continue; }
    if (t === '{' || t === '<') { const n: Txt = []; top.push({ k: key || '?', v: n as any }); stack.push(n); key = ''; colon = false; continue; }
    if (t === '}' || t === '>') { if (stack.length > 1) stack.pop(); else errors++; key = ''; colon = false; continue; }
    if (t === '[' || t === ']') { if (t === ']') { key = ''; colon = false; } continue; }
    if (colon) { top.push({ k: key, v: /^["']/.test(t) ? t.slice(1, -1).replace(/\\(["'\\])/g, '$1') : t }); if (s.slice(re.lastIndex).trimStart()[0] !== ',') colon = false; continue; }
    key = t;
  }
  return { tree: root, errors: errors + stack.length - 1 };
}
const tAll = (t: Txt, k: string): Txt[] => t.filter((x) => x.k === k && typeof x.v !== 'string').map((x) => x.v as any);
const tStr = (t: Txt, k: string): string => { const x = t.find((q) => q.k === k); return x && typeof x.v === 'string' ? x.v : ''; };
const tStrs = (t: Txt, k: string): string[] => t.filter((x) => x.k === k && typeof x.v === 'string').map((x) => x.v as string);

// ---------- ONNX ----------
const OT = ['', 'float32', 'uint8', 'int8', 'uint16', 'int16', 'int32', 'int64', 'string', 'bool', 'float16', 'float64', 'uint32', 'uint64', 'complex64', 'complex128', 'bfloat16', 'float8e4m3fn', 'float8e4m3fnuz', 'float8e5m2', 'float8e5m2fnuz', 'uint4', 'int4', 'float4e2m1', 'float8e8m0', 'uint2', 'int2'];
const WIDTH: Record<string, number> = { float64: 8, int64: 8, uint64: 8, complex64: 8, complex128: 16, float32: 4, int32: 4, uint32: 4, float16: 2, bfloat16: 2, int16: 2, uint16: 2, int8: 1, uint8: 1, bool: 1, float8e4m3fn: 1, float8e5m2: 1, uint4: 0.5, int4: 0.5 };
const prod = (d: number[]) => d.reduce((a, x) => a * x, 1);
function onnxTensor(t: Pb): TensorRow & { external?: string } {
  const dims = t.nums(1), type = OT[t.num(2) ?? 0] ?? `type ${t.num(2)}`, ext = t.subs(13).map((e) => [e.str(1), e.str(2)]), values = prod(dims);
  return { name: t.str(8), dims: dims.join('×') || 'scalar', type, values, bytes: t.one(9)?.d.length ?? (WIDTH[type] ? values * WIDTH[type] : undefined), ...(ext.length ? { external: ext.map(([k, v]) => `${k}=${v}`).join(' ') } : {}) };
}
const onnxValue = (b: Pb): string => { const ty = b.sub(2).sub(1), el = OT[ty.num(1) ?? 0] ?? '?', sh = ty.has(2, 2) ? ty.sub(2).subs(1).map((d) => d.str(2) || String(d.num(1) ?? '?')).join('×') : '?'; return `${b.str(1)}${ty.f.length ? ` ${el}[${sh}]` : ''}`; };
function onnxAttr(a: Pb): string {
  const n = a.str(1), ty = a.num(20) ?? 0;
  const v = ty === 1 || (!ty && a.one(2)) ? String(Number((a.float(2) ?? 0).toPrecision(7))) : ty === 2 || (!ty && a.one(3)) ? String(a.num(3) ?? 0) : ty === 3 || (!ty && a.one(4)) ? JSON.stringify(cutText(a.str(4), 200)) : ty === 4 ? (() => { const t = onnxTensor(a.sub(5)); return `<${t.type}[${t.dims}]>`; })() : ty === 5 ? `<graph ${a.sub(6).str(2)}>` : ty === 6 ? `[${a.all(7).length ? plural(a.all(7).reduce((s, d) => s + d.length / 4, 0), 'float') : a.f.filter((x) => x.n === 7).map((x) => Number(x.d.readFloatLE(0).toPrecision(7))).join(', ')}]` : ty === 7 || a.nums(8).length ? `[${a.nums(8).slice(0, 40).join(', ')}${a.nums(8).length > 40 ? `, … +${a.nums(8).length - 40}` : ''}]` : ty === 8 ? `[${a.strs(9).slice(0, 20).map((x) => JSON.stringify(cutText(x, 60))).join(', ')}]` : `type ${ty}`;
  return `${n}=${v}`;
}
function onnx(b: Buffer): ModelRead {
  const m = new Pb(b);
  if (m.one(1)?.w !== 0 || !m.has(7, 2)) throw new Error('This is not an ONNX model (no graph).');
  const g = m.sub(7), init = [...g.subs(5), ...g.subs(15).map((s) => s.sub(1))].map(onnxTensor), names = new Set(init.map((t) => t.name)), nodes: Layer[] = [], doms = new Set<string>();
  const walk = (gr: Pb, pre: string, d: number): void => { for (const n of gr.subs(1)) { const op = n.str(4), dom = n.str(7); if (dom && dom !== 'ai.onnx') doms.add(dom); nodes.push({ name: pre + (n.str(3) || `#${nodes.length}`), type: dom ? `${dom}.${op}` : op, inputs: n.strs(1).join(', '), outputs: n.strs(2).join(', '), details: cutText(n.subs(5).map(onnxAttr).join(' '), 600) }); if (d < 8) for (const a of n.subs(5)) for (const s of [...a.subs(6), ...a.subs(11)]) if (s.f.length) walk(s, `${pre}${n.str(3) || op}/`, d + 1); } };
  walk(g, '', 0);
  const fns = m.subs(25);
  for (const f of fns) doms.delete(f.str(10));
  for (const d of [...doms]) if (/^ai\.onnx(\.|$)/.test(d)) doms.delete(d);
  const ops = topCounts(count(nodes.map((n) => n.type)), 200), risks: string[] = [];
  const ext = init.filter((t) => t.external), esc = ext.filter((t) => /location=(\.\.|\/|[A-Za-z]:|.*[\\/]\.\.[\\/])/.test(t.external!));
  if (esc.length) risks.push(`${plural(esc.length, 'tensor')} read from outside the model folder: ${cutText(esc.map((t) => t.external).join('; '), 400)}`);
  if (doms.size) risks.push(`operators outside the ONNX standard, provided by a native library: ${[...doms].join(', ')}`);
  return {
    info: { format: `ONNX (IR ${m.num(1)})`, producer: `${m.str(2)} ${m.str(3)}`.trim() || undefined, domain: m.str(4) || undefined, version: m.num(5), description: cutText(m.str(6) || g.str(10), 2000) || undefined, graph: g.str(2), opset: m.subs(8).map((x) => `${x.str(1) || 'ai.onnx'} ${x.num(2) ?? 0}`), inputs: cutList(g.subs(11).filter((x) => !names.has(x.str(1))).map(onnxValue), 200), outputs: cutList(g.subs(12).map(onnxValue), 200), nodes: nodes.length, operators: ops, parameters: init.reduce((s, t) => s + t.values, 0), tensors: init.length, ...(ext.length ? { external_data: plural(ext.length, 'tensor') } : {}), ...(fns.length ? { functions: cutList(fns.map((f) => `${f.str(10) ? f.str(10) + '.' : ''}${f.str(1)}`), 200) } : {}), ...(m.all(14).length ? { metadata: Object.fromEntries(m.map(14).slice(0, 200).map(([k, d]) => [k, cutText(d.toString('utf8'), 2000)])) } : {}) },
    tensors: init, layers: nodes, risks,
  };
}
const count = (l: string[]): Map<string, number> => { const m = new Map<string, number>(); for (const x of l) m.set(x, (m.get(x) ?? 0) + 1); return m; };

// ---------- Core ML ----------
const CT: Record<number, string> = { 1: 'int64', 2: 'double', 3: 'string', 4: 'image', 5: 'multi-array', 6: 'dictionary', 7: 'sequence', 8: 'state' };
const coreFeature = (f: Pb): string => { const t = f.sub(3), k = t.f.find((x) => CT[x.n]), s = k ? new Pb(k.d) : null; let d = ''; if (k?.n === 4 && s) d = ` ${s.num(1) ?? '?'}×${s.num(2) ?? '?'} ${({ 10: 'grayscale', 20: 'RGB', 30: 'BGR', 40: 'grayscale float16' } as any)[s.num(3) ?? 0] ?? ''}`; if (k?.n === 5 && s) d = `[${s.nums(1).join('×')}] ${({ 65568: 'float32', 65600: 'double', 131104: 'int32', 65552: 'float16' } as any)[s.num(2) ?? 0] ?? ''}`; return `${f.str(1)}: ${k ? CT[k.n] : '?'}${d}${f.str(2) ? ` — ${cutText(f.str(2), 200)}` : ''}`; };
const NNL: Record<number, string> = Object.fromEntries('100:convolution 120:pooling 130:activation 140:innerProduct 150:embedding 160:batchnorm 165:mvn 170:l2normalize 175:softmax 180:lrn 190:crop 200:padding 210:upsample 211:resizeBilinear 212:cropResize 220:unary 230:add 231:multiply 240:average 245:scale 250:bias 260:max 261:min 270:dot 280:reduce 290:loadConstant 300:reshape 301:flatten 310:permute 320:concat 330:split 340:sequenceRepeat 345:reorganizeData 350:slice 400:simpleRecurrent 410:gru 420:uniDirectionalLSTM 430:biDirectionalLSTM 500:custom 600:copy 605:branch 615:loop 620:loopBreak 625:loopContinue 635:rangeStatic 640:rangeDynamic 660:clip 665:ceil 670:floor 680:sign 685:round 700:exp2 710:sin 715:cos 720:tan 730:asin 735:acos 740:atan 750:sinh 755:cosh 760:tanh 770:asinh 775:acosh 780:atanh 790:erf 795:gelu 815:equal 820:notEqual 825:lessThan 827:lessEqual 830:greaterThan 832:greaterEqual 840:logicalOr 845:logicalXor 850:logicalNot 855:logicalAnd 865:modBroadcastable 870:minBroadcastable 875:maxBroadcastable 880:addBroadcastable 885:powBroadcastable 890:divideBroadcastable 895:floorDivBroadcastable 900:multiplyBroadcastable 905:subtractBroadcastable 920:tile 925:stack 930:gather 935:scatter 940:gatherND 945:scatterND 950:softmaxND 952:gatherAlongAxis 954:scatterAlongAxis 960:reverse 965:reverseSeq 975:splitND 980:concatND 985:transpose 995:sliceStatic 1000:sliceDynamic 1005:slidingWindows 1015:topK 1020:argMin 1025:argMax 1040:embeddingND 1045:batchedMatmul 1065:getShape 1070:loadConstantND 1080:fillLike 1085:fillStatic 1090:fillDynamic 1100:broadcastToLike 1105:broadcastToStatic 1110:broadcastToDynamic 1120:squeeze 1125:expandDims 1130:flattenTo2D 1135:reshapeLike 1140:reshapeStatic 1145:reshapeDynamic 1150:rankPreservingReshape 1155:constantPad 1170:randomNormalLike 1175:randomNormalStatic 1180:randomNormalDynamic 1190:randomUniformLike 1195:randomUniformStatic 1200:randomUniformDynamic 1210:randomBernoulliLike 1215:randomBernoulliStatic 1220:randomBernoulliDynamic 1230:categoricalDistribution 1250:reduceL1 1255:reduceL2 1260:reduceMax 1265:reduceMin 1270:reduceSum 1275:reduceProd 1280:reduceMean 1285:reduceLogSum 1290:reduceSumSquare 1295:reduceLogSumExp 1313:whereNonZero 1315:matrixBandPart 1320:lowerTriangular 1325:upperTriangular 1330:whereBroadcastable 1350:layerNormalization 1400:NonMaximumSuppression 1450:oneHot 1455:cumSum 1460:clampedReLU 1461:argSort 1465:pooling3d 1466:globalPooling3d 1470:sliceBySize 1471:convolution3d'.split(' ').map((s) => { const [a, c] = s.split(':'); return [Number(a), c]; }));
/** Weights of a Core ML layer: sizes of the WeightParams messages (float, float16, quantized or raw). */
function coreml(b: Buffer, depth = 0): ModelRead {
  const m = new Pb(b), d = m.sub(2), kind = m.f.find((x) => CORE[x.n] && x.w === 2);
  if (!m.f.length || !kind) throw new Error('This is not a Core ML model.');
  const layers: Layer[] = [], risks: string[] = [], meta = d.sub(100), body = new Pb(kind.d), sub: any[] = [];
  if ([303, 403, 500].includes(kind.n)) for (const l of body.subs(1)) { const t = l.f.find((x) => NNL[x.n] && x.w === 2); layers.push({ name: l.str(1), type: t ? NNL[t.n] : '?', inputs: l.strs(2).join(', '), outputs: l.strs(3).join(', '), details: t?.n === 500 ? `class ${new Pb(t.d).str(10)}` : t ? `${plural(t.d.length, 'byte')}` : '' }); if (t?.n === 500) risks.push(`custom layer “${l.str(1)}”: runs the class ${new Pb(t.d).str(10)} of the application`); }
  if (kind.n === 502) for (const [fn, fd] of body.map(2)) { const f = new Pb(fd), opset = f.str(2); for (const [, bd] of f.map(3)) { const bl = new Pb(bd); const walk = (x: Pb, pre: string) => { for (const op of x.subs(3)) { const outs = op.subs(3).map((o) => o.str(1)); layers.push({ name: pre + (outs[0] ?? ''), type: op.str(1), inputs: op.map(2).map(([k, a]) => `${k}=${new Pb(a).subs(1).map((q) => q.str(1) || 'const').join('|')}`).join(', '), outputs: outs.join(', '), details: pre ? '' : `${fn} (${opset})` }); for (const k of op.subs(4)) walk(k, `${pre}${outs[0] ?? op.str(1)}/`); } }; walk(bl, ''); } }
  if ([200, 201, 202].includes(kind.n) && depth < 6) { const p = kind.n === 202 ? body : body.sub(1), names = p.strs(2); p.all(1).forEach((x, i) => { const r = coreml(x, depth + 1); sub.push({ name: names[i] || `#${i}`, kind: r.info.kind, inputs: r.info.inputs, outputs: r.info.outputs }); for (const l of r.layers ?? []) layers.push({ ...l, name: `${names[i] || i}/${l.name}` }); risks.push(...(r.risks ?? [])); }); }
  if ([302, 402].includes(kind.n)) { const e = body.sub(1); layers.push({ name: 'trees', type: 'tree ensemble', details: `${plural(new Set(e.subs(1).map((n) => n.num(1) ?? 0)).size, 'tree')}, ${plural(e.all(1).length, 'node')}` }); }
  if (kind.n === 555) risks.push(`custom model: runs the class ${body.str(1)} of the application`);
  if (kind.n === 556) risks.push('linked model: loads another file of the application');
  const classes = [...body.sub(100).strs(1), ...(body.has(101, 2) ? body.sub(101).nums(1).map(String) : [])];
  return { info: { format: `Core ML (specification ${m.num(1)})`, kind: CORE[kind.n], description: meta.str(1) || undefined, author: meta.str(3) || undefined, version: meta.str(2) || undefined, license: cutText(meta.str(4), 500) || undefined, updatable: m.num(10) ? 'yes' : undefined, inputs: d.subs(1).map(coreFeature), outputs: d.subs(10).map(coreFeature), ...(d.all(13).length ? { state: d.subs(13).map(coreFeature) } : {}), ...(d.str(11) ? { predicted: d.str(11) } : {}), ...(classes.length ? { classes: cutList(classes, 100) } : {}), ...(sub.length ? { models: sub } : {}), layers: layers.length, types: topCounts(count(layers.map((l) => l.type)), 100), ...(meta.all(100).length ? { metadata: Object.fromEntries(meta.map(100).slice(0, 100).map(([k, v]) => [k, cutText(v.toString('utf8'), 1000)])) } : {}) }, layers, risks };
}

// ---------- TensorFlow ----------
const TFT = ['', 'float32', 'float64', 'int32', 'uint8', 'int16', 'int8', 'string', 'complex64', 'int64', 'bool', 'qint8', 'quint8', 'qint32', 'bfloat16', 'qint16', 'quint16', 'uint16', 'complex128', 'float16', 'resource', 'variant', 'uint32', 'uint64', 'float8e5m2', 'float8e4m3fn', 'float8e4m3fnuz', 'float8e4m3b11fnuz', 'float8e5m2fnuz', 'int4', 'uint4'];
const TFRISK: Record<string, string> = { ReadFile: 'reads a file', WriteFile: 'writes a file', MatchingFiles: 'lists files', PyFunc: 'runs a Python function of the program', PyFuncStateless: 'runs a Python function of the program', EagerPyFunc: 'runs a Python function of the program', RemoteCall: 'runs on another machine', SdcaOptimizer: '', GetSessionHandle: '', DebugIdentity: 'sends tensors to a debug address', DebugIdentityV2: 'writes tensors to a dump folder', DebugIdentityV3: 'sends tensors to a debug address', TPUExecute: '', GenerateBigQueryReaderPartitions: 'reads BigQuery', BigQueryReader: 'reads BigQuery', LoadAndRemapMatrix: 'reads a checkpoint', DecodeRaw: '' };
const tfShape = (s: Pb): string => (s.num(3) ? 'unknown rank' : s.subs(2).map((d) => { const n = d.num(1) ?? 0; return n < 0 ? '?' : String(n); }).join('×') || 'scalar');
function tfGraph(g: Pb): { layers: Layer[]; tensors: TensorRow[]; risks: string[]; functions: string[] } {
  const layers: Layer[] = [], tensors: TensorRow[] = [], risks = new Map<string, number>();
  const node = (n: Pb, pre: string) => {
    const op = n.str(2), at = new Map(n.map(5)), dt = at.get('dtype') ?? at.get('T'), type = dt ? TFT[new Pb(dt).num(6) ?? 0] : '';
    if (op === 'Const') { const t = new Pb(at.get('value') ?? EMPTY).sub(8), dims = t.sub(2).subs(2).map((d) => d.num(1) ?? 0), ty = TFT[t.num(1) ?? 0] ?? '?', c = t.one(4)?.d.length; tensors.push({ name: pre + n.str(1), dims: dims.join('×') || 'scalar', type: ty, values: prod(dims), bytes: c }); }
    if (TFRISK[op]) risks.set(op, (risks.get(op) ?? 0) + 1);
    const sh = at.get('shape');
    layers.push({ name: pre + n.str(1), type: op, inputs: n.strs(3).join(', '), details: [type, sh ? `[${tfShape(new Pb(sh).sub(7))}]` : ''].filter(Boolean).join(' ') });
  };
  for (const n of g.subs(1)) node(n, '');
  const fns = g.sub(2).subs(1).map((f) => { const nm = f.sub(1).str(1); for (const n of f.subs(3)) node(n, `${nm}/`); return nm; });
  return { layers, tensors, risks: [...risks].map(([op, n]) => `${op} (×${n}): ${TFRISK[op]}`), functions: fns };
}
const tfInfo = (b: Pb): any => ({ tensor: b.str(1), type: TFT[b.num(2) ?? 0], shape: tfShape(b.sub(3)) });
function tensorflow(b: Buffer): ModelRead {
  const t = new Pb(b), metas = t.one(1)?.w === 0 ? t.subs(2) : t.f.some((x) => x.n === 1 && x.w === 2 && isTfNode(x.d)) ? null : [t];
  if (!metas) { const g = tfGraph(t); return { info: { format: 'TensorFlow graph (GraphDef)', producer: t.sub(4).num(1), nodes: g.layers.length, operators: topCounts(count(g.layers.map((l) => l.type)), 200), inputs: cutList(g.layers.filter((l) => l.type === 'Placeholder').map((l) => `${l.name} ${l.details}`), 100), constants: g.tensors.length, parameters: g.tensors.reduce((s, x) => s + x.values, 0), ...(g.functions.length ? { functions: cutList(g.functions, 200) } : {}) }, tensors: g.tensors, layers: g.layers, risks: g.risks }; }
  const all = metas.map((m) => ({ m, g: tfGraph(m.sub(2)) })), i0 = all[0]?.m.sub(1);
  const sigs = all.flatMap(({ m }) => m.map(5).map(([name, d]) => { const s = new Pb(d); return { name, method: s.str(3), inputs: Object.fromEntries(s.map(1).map(([k, v]) => [k, tfInfo(new Pb(v))])), outputs: Object.fromEntries(s.map(2).map(([k, v]) => [k, tfInfo(new Pb(v))])) }; }));
  const layers = all.flatMap((x) => x.g.layers), tensors = all.flatMap((x) => x.g.tensors);
  return { info: { format: t.one(1)?.w === 0 ? `TensorFlow SavedModel (schema ${t.num(1)})` : 'TensorFlow checkpoint graph (MetaGraphDef)', tensorflow: i0?.str(5) || undefined, tags: all.flatMap(({ m }) => m.sub(1).strs(4)), graphs: all.length, signatures: sigs, nodes: layers.length, operators: topCounts(count(layers.map((l) => l.type)), 200), constants: tensors.length, functions: cutList(all.flatMap((x) => x.g.functions), 200) }, tensors, layers, risks: [...new Set(all.flatMap((x) => x.g.risks))] };
}
function tensorflowText(s: string): ModelRead {
  const { tree, errors } = textProto(s), graphs: Txt[] = tree.some((x) => x.k === 'node') ? [tree] : [...tAll(tree, 'graph_def'), ...tAll(tree, 'meta_graphs').flatMap((m) => tAll(m, 'graph_def'))], nodes = graphs.flatMap((g) => [...tAll(g, 'node'), ...tAll(g, 'library').flatMap((l) => tAll(l, 'function')).flatMap((f) => tAll(f, 'node_def'))]);
  const layers = nodes.map((n) => ({ name: tStr(n, 'name'), type: tStr(n, 'op'), inputs: tStrs(n, 'input').join(', ') })), risks = [...count(layers.map((l) => l.type))].filter(([op]) => TFRISK[op]).map(([op, n]) => `${op} (×${n}): ${TFRISK[op]}`);
  return { info: { format: 'TensorFlow graph (text)', nodes: layers.length, operators: topCounts(count(layers.map((l) => l.type)), 200) }, layers, risks, notes: errors ? [`${plural(errors, 'unbalanced brace')}: the end of the file may be missing`] : [] };
}
/** TFRecord: framed records; the events of TensorBoard are decoded. */
export function tfRecords(b: Buffer, max = 2000): any {
  let p = 0, n = 0, cut = false;
  const ev: any[] = [], tags = new Map<string, { points: number; first?: number; last?: number; step?: number }>();
  let version = '', graph = 0;
  while (p + 12 <= b.length) {
    const l = Number(b.readBigUInt64LE(p)); if (p + 16 + l > b.length) { cut = true; break; }
    const r = new Pb(b.subarray(p + 12, p + 12 + l)); p += 16 + l; n++;
    if (r.bad) continue;
    if (r.str(3) && !version) version = r.str(3);
    if (r.has(4, 2)) graph++;
    const step = r.num(2) ?? 0, wall = r.float(1);
    for (const v of r.sub(5).subs(1)) { const tag = v.str(1), x = v.float(2) ?? tensorScalar(v.sub(8)), t = tags.get(tag) ?? { points: 0 }; t.points++; if (x !== undefined) { t.first ??= x; t.last = x; } t.step = step; tags.set(tag, t); if (ev.length < max && x !== undefined) ev.push({ step, time: wall ? new Date(wall * 1000).toISOString() : '', tag, value: x }); }
  }
  return { format: version ? `TensorBoard events (${version})` : 'TFRecord', records: n, ...(graph ? { graphs: graph } : {}), ...(tags.size ? { series: [...tags].map(([tag, t]) => ({ tag, ...t })) } : {}), ...(ev.length ? { values: ev } : {}), ...(cut ? { note: `cut at 0x${p.toString(16)}` } : {}) };
}
const tensorScalar = (t: Pb): number | undefined => (t.one(4)?.d.length === 4 && t.num(1) === 1 ? t.one(4)!.d.readFloatLE(0) : t.float(5));

// ---------- Caffe, Paddle, SentencePiece ----------
const V1 = 'NONE ACCURACY BNLL CONCAT CONVOLUTION DATA DROPOUT EUCLIDEAN_LOSS FLATTEN HDF5_DATA HDF5_OUTPUT IM2COL IMAGE_DATA INFOGAIN_LOSS INNER_PRODUCT LRN MULTINOMIAL_LOGISTIC_LOSS POOLING RELU SIGMOID SOFTMAX SOFTMAX_LOSS SPLIT TANH WINDOW_DATA ELTWISE POWER SIGMOID_CROSS_ENTROPY_LOSS HINGE_LOSS MEMORY_DATA ARGMAX THRESHOLD DUMMY_DATA SLICE MVN ABSVAL SILENCE CONTRASTIVE_LOSS EXP DECONVOLUTION'.split(' ');
function caffe(b: Buffer): ModelRead {
  const m = new Pb(b), old = !m.has(100, 2), layers: Layer[] = [], tensors: TensorRow[] = [];
  for (const l of m.subs(old ? 2 : 100)) {
    const name = l.str(old ? 4 : 1), type = old ? V1[l.num(5) ?? 0] ?? String(l.num(5)) : l.str(2);
    layers.push({ name, type, inputs: l.strs(old ? 2 : 3).join(', '), outputs: l.strs(old ? 3 : 4).join(', ') });
    l.subs(old ? 6 : 7).forEach((q, i) => { const dims = q.has(7, 2) ? q.sub(7).nums(1) : [q.num(1), q.num(2), q.num(3), q.num(4)].map((x) => x ?? 1), n = q.all(5).reduce((s, d) => s + d.length / 4, 0) || q.f.filter((x) => x.n === 5).length || q.all(8).reduce((s, d) => s + d.length / 8, 0); tensors.push({ name: `${name}.${i}`, dims: dims.join('×'), type: q.has(8, 2) ? 'float64' : 'float32', values: n || prod(dims), bytes: n * 4 }); });
  }
  return { info: { format: `Caffe model${old ? ' (first version of the layers)' : ''}`, name: m.str(1), inputs: m.strs(3), layers: layers.length, types: topCounts(count(layers.map((l) => l.type)), 100), parameters: tensors.reduce((s, t) => s + t.values, 0) }, layers, tensors };
}
function caffeText(s: string): ModelRead {
  const { tree, errors } = textProto(s), layers = [...tAll(tree, 'layer'), ...tAll(tree, 'layers')].map((l) => ({ name: tStr(l, 'name'), type: tStr(l, 'type'), inputs: tStrs(l, 'bottom').join(', '), outputs: tStrs(l, 'top').join(', '), details: cutText(l.filter((x) => /_param$/.test(x.k) && typeof x.v !== 'string').map((x) => `${x.k.replace(/_param$/, '')}(${(x.v as any as Txt).filter((q) => typeof q.v === 'string').map((q) => `${q.k}=${q.v}`).join(' ')})`).join(' '), 400) })), risks = layers.filter((l) => l.type === 'Python').map((l) => `layer “${l.name}” runs Python code: ${l.details}`);
  return { info: { format: 'Caffe network (prototxt)', name: tStr(tree, 'name'), inputs: tStrs(tree, 'input'), layers: layers.length, types: topCounts(count(layers.map((l) => l.type)), 100) }, layers, risks, notes: errors ? [`${plural(errors, 'unbalanced brace')}: the end of the file may be missing`] : [] };
}
/** A network written as text Protobuf, whatever the engine: its operators in order. */
function netText(s: string, format: string, key: string, inp: string, outp: string): ModelRead {
  const { tree, errors } = textProto(s), g = tAll(tree, 'graph')[0] ?? tree, layers = tAll(g, key).map((o, i) => ({ name: tStr(o, 'name') || `#${i}`, type: tStr(o, 'op_type') || tStr(o, 'type'), inputs: tStrs(o, inp).join(', '), outputs: tStrs(o, outp).join(', ') }));
  return { info: { format, name: tStr(g, 'name') || tStr(tree, 'name'), producer: tStr(tree, 'producer_name') || undefined, layers: layers.length, operators: topCounts(count(layers.map((l) => l.type)), 200) }, layers, notes: errors ? [`${plural(errors, 'unbalanced brace')}: the end of the file may be missing`] : [] };
}
function paddleJson(j: any): ModelRead {
  const layers: Layer[] = [], walk = (o: any, d: number): void => { if (!o || typeof o !== 'object' || d > 80) return; if (Array.isArray(o)) { for (const x of o) walk(x, d + 1); return; } const op = o['#']; if (typeof op === 'string' && (Array.isArray(o.O) || Array.isArray(o.I) || o.O || o.I)) { const io = (v: any) => (Array.isArray(v) ? v : v ? [v] : []).map((x: any) => x?.['%'] ?? '?').join(', '); layers.push({ name: `#${layers.length}`, type: op, inputs: io(o.I), outputs: io(o.O) }); } for (const v of Object.values(o)) walk(v, d + 1); };
  walk(j.program, 0);
  return { info: { format: 'PaddlePaddle program (PIR)', version: j.base_code?.version, trainable: j.base_code?.trainable, operations: layers.length, operators: topCounts(count(layers.map((l) => l.type)), 200) }, layers };
}
const PDT: Record<number, string> = { 0: 'bool', 1: 'int16', 2: 'int32', 3: 'int64', 4: 'float16', 5: 'float32', 6: 'float64', 7: 'tensor', 8: 'selected rows', 9: 'feed list', 10: 'fetch list', 19: 'size_t', 20: 'uint8', 21: 'int8', 22: 'bfloat16', 23: 'complex64', 24: 'complex128' };
function paddle(b: Buffer): ModelRead {
  const m = new Pb(b), layers: Layer[] = [], tensors: TensorRow[] = [];
  for (const bl of m.subs(1)) {
    for (const v of bl.subs(3)) if (v.num(3)) { const t = v.sub(2).sub(3).sub(1), dims = t.nums(2); if (v.sub(2).num(1) === 7) tensors.push({ name: v.str(1), dims: dims.join('×'), type: PDT[t.num(1) ?? 5] ?? '?', values: prod(dims.map((d) => Math.max(1, d))) }); }
    for (const o of bl.subs(4)) { const io = (n: number) => o.subs(n).map((x) => `${x.str(1)}=${x.strs(2).join('|')}`).join(', '); layers.push({ name: `#${layers.length}`, type: o.str(3), inputs: io(1), outputs: io(2) }); }
  }
  return { info: { format: 'PaddlePaddle program', version: m.sub(4).num(1), blocks: m.all(1).length, operators: topCounts(count(layers.map((l) => l.type)), 200), layers: layers.length, parameters: tensors.reduce((s, t) => s + t.values, 0) }, layers, tensors, risks: layers.some((l) => l.type === 'py_func') ? ['py_func: runs a Python function of the program'] : [] };
}
function sentencePiece(b: Buffer): ModelRead {
  const m = new Pb(b), p = m.subs(1), T = ['', 'normal', 'unknown', 'control', 'user-defined', 'unused', 'byte'], tr = m.sub(2);
  return { info: { format: 'SentencePiece tokenizer', model: ({ 1: 'unigram', 2: 'BPE', 3: 'words', 4: 'characters' } as any)[tr.num(3) ?? 1], pieces: p.length, kinds: Object.fromEntries(count(p.map((x) => T[x.num(3) ?? 1] ?? '?'))), training: cutList(tr.strs(1), 20), special: p.filter((x) => [2, 3, 4].includes(x.num(3) ?? 1)).slice(0, 100).map((x) => x.str(1)), first: p.slice(0, 60).map((x) => x.str(1)) }, layers: p.map((x, i) => ({ name: String(i), type: T[x.num(3) ?? 1] ?? '?', details: `${JSON.stringify(x.str(1))} ${Number((x.float(2) ?? 0).toPrecision(6))}` })) };
}

// ---------- Keras ----------
/** Layers of a Keras configuration, nested models included. */
function kerasLayers(c: any, pre = '', d = 0): Layer[] {
  const l = Array.isArray(c) ? c : c?.config?.layers ?? c?.layers ?? (Array.isArray(c?.config) ? c.config : []), out: Layer[] = [];
  for (const x of l) {
    const k = x?.config ?? {}, name = k.name ?? x?.name ?? '', type = x?.registered_name || x?.class_name || '?';
    const inb = cutText(inbound(x?.inbound_nodes).join(', '), 400);
    const det = Object.entries(k).filter(([q, v]) => !/^(name|trainable|dtype|module|registered_name|layers|.*_(initializer|regularizer|constraint)|input_layers|output_layers|build_config)$/.test(q) && v !== null && v !== false && typeof v !== 'object').map(([q, v]) => `${q}=${cutText(String(v), 80)}`).join(' ');
    const shp = k.batch_shape ?? k.batch_input_shape, act = typeof k.activation === 'object' && k.activation ? ` activation=${k.activation.config?.name ?? k.activation.class_name ?? k.activation.config ?? '?'}` : '';
    out.push({ name: pre + name, type, inputs: inb || undefined, details: cutText(`${shp ? `input=${JSON.stringify(shp)} ` : ''}${det}${act}`.trim(), 600) });
    if (d < 10 && (k.layers || (x?.class_name === 'Sequential' && Array.isArray(k)))) out.push(...kerasLayers(k.layers ? k : x, `${pre}${name}/`, d + 1));
    if (d < 10 && k.layer?.class_name) out.push(...kerasLayers([k.layer], `${pre}${name}/`, d + 1));
  }
  return out;
}
const inbound = (v: any): string[] => { const o: string[] = []; const go = (x: any, n: number): void => { if (n > 8 || !x) return; if (Array.isArray(x)) { if (typeof x[0] === 'string' && typeof x[1] === 'number') o.push(x[0]); else x.forEach((q) => go(q, n + 1)); } else if (typeof x === 'object') { if (Array.isArray(x.keras_history)) o.push(String(x.keras_history[0])); else Object.values(x).forEach((q) => go(q, n + 1)); } }; go(v, 0); return [...new Set(o)]; };
/** Python bytecode hidden in the Lambda layers of a configuration. */
function kerasLambdas(c: any): { name: string; text: string }[] {
  const out: { name: string; text: string }[] = [];
  const go = (x: any, name: string, d: number): void => {
    if (!x || typeof x !== 'object' || d > 60) return;
    const nm = x.config?.name ?? name, f = x.class_name === 'Lambda' ? x.config?.function : undefined;
    const raw = Array.isArray(f) ? f[0] : f?.class_name === '__lambda__' ? f.config?.code : undefined;
    if (typeof raw === 'string') { const r = marshalSource(Buffer.from(raw, 'base64')); out.push({ name: `Lambda layer “${nm}”`, text: r ? `# Python ${r.ver} bytecode\n${r.source}` : `# bytecode of an unread version, ${raw.length} base64 characters\n${cutText(raw, 4000)}` }); }
    for (const v of Object.values(x)) go(v, nm, d + 1);
  };
  go(c, '', 0);
  return out;
}
function kerasRead(cfg: any, info: any, tensors: TensorRow[]): ModelRead {
  const layers = kerasLayers(cfg), code = kerasLambdas(cfg), risks = code.map((x) => `${x.name} carries Python bytecode that runs when the model is loaded or used`);
  return { info: { ...info, class: cfg?.class_name, name: cfg?.config?.name, layers: layers.length, types: topCounts(count(layers.map((l) => l.type)), 100), tensors: tensors.length || undefined, parameters: tensors.length ? tensors.reduce((s, t) => s + t.values, 0) : undefined }, layers, tensors, code, risks };
}
const tryJson = (s: any): any => { if (typeof s !== 'string') return undefined; try { return JSON.parse(s); } catch { return undefined; } };
const h5Tensors = (h: any): TensorRow[] => h.objects.filter((x: any) => x.kind === 'data' && x.type).map((x: any) => { const dims = /^[\d×]+$/.test(x.shape ?? '') ? String(x.shape).split('×').map(Number) : [1], v = prod(dims); return { name: String(x.path).replace(/^\/+/, ''), dims: x.shape ?? 'scalar', type: x.type, values: v, bytes: WIDTH[x.type] ? v * WIDTH[x.type] : undefined }; });
/** A Keras model saved as HDF5, or null when the file is another HDF5. */
export function kerasH5(b: Buffer): ModelRead | null {
  const h = hdf5(b, 1_000_000, 1 << 28), root = h.objects.find((x: any) => x.path === '/')?.attributes ?? {}, weights = root.layer_names !== undefined || root.keras_version !== undefined;
  if (root.model_config === undefined && !weights) return null;
  const cfg = tryJson(root.model_config), tr = tryJson(root.training_config);
  const r = kerasRead(cfg, { format: `Keras (HDF5)${cfg ? '' : ', weights only'}`, keras: root.keras_version, backend: root.backend, ...(tr ? { training: { optimizer: tr.optimizer_config?.class_name, loss: tr.loss ?? tr.loss_function, metrics: tr.metrics ?? tr.weighted_metrics } } : {}) }, h5Tensors(h));
  if (root.model_config !== undefined && !cfg) r.notes = ['the architecture (model_config) could not be read in full'];
  return r;
}
function kerasZip(files: FileOf[]): ModelRead {
  const g = (n: string) => files.find((f) => f.path === n || f.path.endsWith('/' + n)), cfg = tryJson(g('config.json')?.read().toString('utf8')), md = tryJson(g('metadata.json')?.read().toString('utf8')), w = files.find((f) => /\.weights\.h5$/.test(f.path)), nz = files.find((f) => /\.weights\.npz$/.test(f.path));
  let t: TensorRow[] = [];
  const notes: string[] = [];
  if (w) try { t = h5Tensors(hdf5(w.read(), 1_000_000)); } catch (e: any) { notes.push(`weights not read: ${e.message}`); }
  if (nz) notes.push(`weights in ${nz.path}: see “unpack”`);
  const r = kerasRead(cfg, { format: 'Keras 3 (.keras)', keras: md?.keras_version, saved: md?.date_saved }, t);
  const extra = files.filter((f) => /^assets\//.test(f.path) && f.size);
  return { ...r, info: { ...r.info, ...(cfg?.compile_config ? { training: { optimizer: cfg.compile_config.optimizer?.class_name ?? cfg.compile_config.optimizer, loss: cfg.compile_config.loss?.class_name ?? cfg.compile_config.loss } } : {}), ...(extra.length ? { assets: extra.map((f) => f.path) } : {}) }, notes };
}

// ---------- PyTorch ----------
function torchZip(files: FileOf[]): ModelRead {
  const at = (re: RegExp) => files.find((f) => re.test(f.path)), data = at(/(^|\/)data\.pkl$/);
  if (!data) throw new Error('data.pkl is missing');
  const list = pickles(data.read()).list, cst = at(/(^|\/)constants\.pkl$/), cl = cst ? pickles(cst.read()).list : [], j = judge([...list, ...cl]), ts = pickleTensors(list[0].result), src = files.filter((f) => /(^|\/)code\/.*\.py$/.test(f.path) && f.size), ver = at(/(^|\/)version$/)?.read().toString('utf8').trim(), fw = at(/\.format_version$/)?.read().toString('utf8').trim();
  const ct = cl.flatMap((x) => pickleTensors(x.result)).map((t) => ({ ...t, name: `constants.${t.name}` }));
  const code = [...src.map((f) => ({ name: f.path.replace(/^[^/]*\/code\//, ''), text: f.read().toString('utf8') })), ...codesOf(list)];
  const bc = at(/(^|\/)bytecode\.pkl$/);
  return {
    info: { format: src.length ? 'PyTorch TorchScript model' : 'PyTorch model (state or whole object)', archive_version: ver, format_version: fw, byte_order: at(/(^|\/)byteorder$/)?.read().toString('utf8'), root: rootClass(list[0].result), tensors: ts.length + ct.length, parameters: [...ts, ...ct].reduce((s, t) => s + t.values, 0), types: Object.fromEntries(count(ts.map((t) => t.type))), ...(src.length ? { source_files: src.length } : {}), ...(bc ? { mobile_bytecode: `${plural(bc.size, 'byte')} (bytecode.pkl)` } : {}), verdict: j.verdict, imports: j.imports, ...(j.calls.length ? { calls: j.calls } : {}), content: ts.length > 200 ? undefined : picklePlain(list[0].result, { depth: 4, items: 40 }) },
    tensors: [...ts, ...ct], code, risks: j.level === 'dangerous' ? [j.verdict] : [], notes: list[0].anomalies,
  };
}
const rootClass = (n: any): string => (n.k === 'call' && n.fn.k === 'global' ? `${n.fn.mod}.${n.fn.name}` : n.k === 'dict' ? `dictionary of ${plural(n.pairs.length, 'entry', 'entries')}` : n.k);
function pickleModel(b: Buffer): ModelRead {
  const all = pickles(b), list = all.list, legacy = isTorchLegacy(list), main = list[legacy ? Math.min(3, list.length - 1) : 0], j = judge(list), ts = pickleTensors(main.result);
  return { info: { format: legacy ? 'PyTorch model (format before 1.6)' : 'Model saved as a Python pickle', root: rootClass(main.result), tensors: ts.length, parameters: ts.reduce((s, t) => s + t.values, 0), verdict: j.verdict, imports: j.imports, ...(j.calls.length ? { calls: j.calls } : {}), content: picklePlain(main.result, { depth: 5, items: 40 }) }, tensors: ts, code: codesOf(list), risks: j.level === 'dangerous' ? [j.verdict] : [], notes: [...main.anomalies, ...(all.error ? [all.error] : [])] };
}

// ---------- Torch7 (Lua) ----------
function torch7(b: Buffer): ModelRead {
  const text = b[0] >= 0x30 && b[0] <= 0x39, bad = (m: string): never => { throw new Error(m); };
  let p = 0, objs = 0;
  const line = () => { const e = b.indexOf(10, p); const s = b.toString('latin1', p, e < 0 ? b.length : e); p = e < 0 ? b.length : e + 1; return s; };
  const tok = () => { while (p < b.length && b[p] <= 32) p++; const s = p; while (p < b.length && b[p] > 32) p++; return b.toString('latin1', s, p); };
  const int = () => { if (text) { const s = tok(), v = Number(s); return Number.isFinite(v) && s !== '' ? v : bad(`Torch7: unreadable integer at 0x${p.toString(16)}`); } const v = b.readInt32LE(p); p += 4; return v; };
  const long = () => { if (text) return int(); const v = Number(b.readBigInt64LE(p)); p += 8; return v; };
  const dbl = () => { if (text) { const s = tok(); return Number(s.replace(/^nan$/, 'NaN').replace(/^(-?)inf$/, '$1Infinity')); } const v = b.readDoubleLE(p); p += 8; return v; };
  const str = () => { const n = int(); if (n < 0 || p + n > b.length) bad('Torch7: cut string'); if (text) p++; const s = b.subarray(p, p + n); p += n; if (text && n) p++; return s; };
  const W: Record<string, number> = { Double: 8, Float: 4, Long: 8, Int: 4, Short: 2, Char: 1, Byte: 1, Cuda: 4, CudaDouble: 8, Half: 2, CudaHalf: 2 };
  const memo = new Map<number, any>(), tensors: TensorRow[] = [], code: { name: string; text: string }[] = [], classes = new Map<string, number>();
  const arr = (kind: string, n: number) => { const w = W[kind] ?? bad(`Torch7: unknown storage ${kind}`); if (text) { if (kind === 'Char' || kind === 'Byte') { p += n; if (b[p] === 10) p++; } else for (let i = 0; i < n; i++) tok(); } else p += n * w; return n; };
  const read = (path: string, d: number): any => {
    if (d > 400) bad('Torch7: objects nested too deeply');
    if (++objs > 5_000_000) bad('Torch7: more than 5,000,000 objects');
    const ty = int();
    switch (ty) {
      case 0: return null;
      case 1: return dbl();
      case 2: return str().toString('utf8');
      case 5: return int() === 1;
      case 3: { const i = int(); if (memo.has(i)) return memo.get(i); const t: any = {}; memo.set(i, t); const n = int(); for (let k = 0; k < n; k++) { const key = read(path, d + 1); t[typeof key === 'object' ? `(object ${k})` : String(key)] = read(`${path}${path ? '.' : ''}${typeof key === 'object' ? k : key}`, d + 1); } return t; }
      case 4: {
        const i = int(); if (memo.has(i)) return memo.get(i);
        let v = str().toString('latin1'), cls = v;
        if (/^V \d+$/.test(v)) cls = str().toString('latin1');
        classes.set(cls, (classes.get(cls) ?? 0) + 1);
        const o: any = { '(class)': cls }; memo.set(i, o);
        const t = cls.match(/^torch\.(\w+?)(Tensor|Storage)$/);
        if (t?.[2] === 'Storage') { o.values = arr(t[1], long()); return o; }
        if (t?.[2] === 'Tensor') { const n = int(), size = Array.from({ length: n }, long); for (let k = 0; k < n; k++) long(); const off = long(); read(path, d + 1); o.size = size.join('×'); tensors.push({ name: path, dims: size.join('×') || 'empty', type: t[1].toLowerCase(), values: n ? prod(size) : 0, bytes: n ? prod(size) * (W[t[1]] ?? 0) : 0, offset: off }); return o; }
        if (cls === 'tds.Hash') { const n = long(); for (let k = 0; k < n; k++) { const key = read(path, d + 1); o[String(key)] = read(`${path}.${key}`, d + 1); } return o; }
        const body = read(path, d + 1); if (body && typeof body === 'object') Object.assign(o, body); return o;
      }
      case 6: case 7: case 8: { const i = ty === 6 ? -objs : int(); if (memo.has(i)) return memo.get(i); const s = str(); const f: any = `(Lua function, ${plural(s.length, 'byte')} of bytecode)`; memo.set(i, f); code.push({ name: path || 'function', text: `-- compiled Lua function, ${plural(s.length, 'byte')}` }); read(path, d + 1); return f; }
      default: return bad(`Torch7: unknown object type ${ty} at 0x${p.toString(16)}`);
    }
  };
  void line;
  const root = read('', 0), layers: Layer[] = [];
  const seen = new Set<any>(), walk = (o: any, path: string, d: number): void => { if (!o || typeof o !== 'object' || seen.has(o) || d > 60) return; seen.add(o); if (typeof o['(class)'] === 'string' && !/^torch\.\w+(Tensor|Storage)$/.test(o['(class)'])) layers.push({ name: path || '(root)', type: o['(class)'], details: cutText(Object.entries(o).filter(([k, v]) => k !== '(class)' && (typeof v === 'number' || typeof v === 'string' || typeof v === 'boolean')).map(([k, v]) => `${k}=${v}`).join(' '), 400) }); for (const [k, v] of Object.entries(o)) walk(v, path ? `${path}.${k}` : k, d + 1); };
  walk(root, '', 0);
  return { info: { format: `Torch7 model (${text ? 'text' : 'binary'})`, root: root?.['(class)'] ?? typeof root, classes: topCounts(classes, 100), tensors: tensors.length, parameters: tensors.filter((t) => !/(gradWeight|gradBias|output|gradInput|_input|fgradInput|finput|buffer)$/.test(t.name)).reduce((s, t) => s + t.values, 0), functions: code.length || undefined }, tensors, layers, code, risks: code.length ? [`${plural(code.length, 'compiled Lua function')} run when the model is used`] : [] };
}

// ---------- Trees, light engines ----------
function lightgbm(s: string): ModelRead {
  const head = s.slice(0, s.search(/\n\s*\nTree=0|\nTree=0/) >>> 0), kv = (t: string) => Object.fromEntries(t.split(/\r?\n/).filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)])), h = kv(head), trees = [...s.matchAll(/^Tree=(\d+)\r?\n([\s\S]*?)(?=^Tree=|^end of trees|(?![\s\S]))/gm)], par = s.match(/\nparameters:\s*\r?\n([\s\S]*?)\r?\nend of parameters/)?.[1], imp = s.match(/\nfeature[_ ]importances:\s*\r?\n([\s\S]*?)\r?\n\r?\n/)?.[1];
  return { info: { format: `LightGBM model ${h.version ?? ''}`.trim(), objective: h.objective, classes: Number(h.num_class) || undefined, features: cutList((h.feature_names ?? '').split(' ').filter(Boolean), 300), trees: trees.length, leaves: trees.reduce((a, t) => a + Number(t[2].match(/^num_leaves=(\d+)/m)?.[1] ?? 0), 0), ...(imp ? { importance: cutList(imp.split(/\r?\n/).filter(Boolean), 100) } : {}), ...(par ? { parameters: Object.fromEntries([...par.matchAll(/\[(\w+): ([^\]]*)\]/g)].filter((m) => m[2]).map((m) => [m[1], m[2]])) } : {}) }, layers: trees.map((t) => { const k = kv(t[2]); return { name: `tree ${t[1]}`, type: 'tree', details: `${plural(Number(k.num_leaves ?? 0), 'leaf', 'leaves')}, features ${[...new Set((k.split_feature ?? '').split(' '))].slice(0, 30).join(' ')}` }; }) };
}
/** UBJSON (and its BJData types): a general binary JSON, the format of recent XGBoost models. */
export function ubjson(b: Buffer, o: { items?: number } = {}): any {
  let p = 0;
  const max = o.items ?? 1_000_000_000;
  const num = (t: string): any => { switch (t) { case 'i': return b.readInt8(p++); case 'U': case 'B': return b[p++]; case 'I': { const v = b.readInt16BE(p); p += 2; return v; } case 'l': { const v = b.readInt32BE(p); p += 4; return v; } case 'L': { const v = b.readBigInt64BE(p); p += 8; return v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : String(v); } case 'd': { const v = b.readFloatBE(p); p += 4; return v; } case 'D': { const v = b.readDoubleBE(p); p += 8; return v; } case 'Z': return null; case 'T': return true; case 'F': return false; case 'C': return String.fromCharCode(b[p++]); case 'S': case 'H': { const n = num(String.fromCharCode(b[p++])); if (p + n > b.length) throw new Error('UBJSON: cut string'); const s = b.toString('utf8', p, p + n); p += n; return s; } } throw new Error(`UBJSON: unknown type 0x${(t.charCodeAt(0) || 0).toString(16)} at 0x${(p - 1).toString(16)}`); };
  const val = (t: string, d: number): any => {
    if (d > 500) throw new Error('UBJSON: nested too deeply');
    if (t !== '[' && t !== '{') return num(t);
    let et = '', n = -1;
    if (b[p] === 0x24) { et = String.fromCharCode(b[p + 1]); p += 2; }
    if (b[p] === 0x23) { p++; n = num(String.fromCharCode(b[p++])); }
    if (t === '[') { const a: any[] = []; let left = 0; for (let i = 0; n < 0 ? b[p] !== 0x5d : i < n; i++) { if (p >= b.length) throw new Error('UBJSON: cut array'); const v = val(et || String.fromCharCode(b[p++]), d + 1); if (a.length < max) a.push(v); else left++; } if (n < 0) p++; if (left) a.push(`… (+${left} more)`); return a; }
    const r: any = {}; for (let i = 0; n < 0 ? b[p] !== 0x7d : i < n; i++) { if (p >= b.length) throw new Error('UBJSON: cut object'); const k = num('S'); r[k] = val(et || String.fromCharCode(b[p++]), d + 1); } if (n < 0) p++; return r;
  };
  while (b[p] === 0x4e) p++;
  return val(String.fromCharCode(b[p++]), 0);
}
function xgboost(b: Buffer): ModelRead {
  if (b.toString('latin1', 0, 4) === 'binf') return xgbBinary(b.subarray(4));
  const j = b[0] === 0x7b && /["\s}]/.test(String.fromCharCode(b[1])) ? JSON.parse(b.toString('utf8')) : ubjson(b), l = j.learner ?? {}, gb = l.gradient_booster ?? {}, m = gb.model ?? gb.gbtree?.model ?? {}, trees: any[] = m.trees ?? [];
  return { info: { format: `XGBoost model (${b[1] === 0x22 || /\s/.test(String.fromCharCode(b[1])) ? 'JSON' : 'UBJSON'})`, version: (j.version ?? []).join('.'), booster: gb.name, objective: l.objective?.name, base_score: l.learner_model_param?.base_score, classes: l.learner_model_param?.num_class, features: cutList(l.feature_names?.length ? l.feature_names.map((n: string, i: number) => `${n}${l.feature_types?.[i] ? ` (${l.feature_types[i]})` : ''}`) : [`${l.learner_model_param?.num_feature ?? '?'} unnamed`], 300), trees: trees.length, nodes: trees.reduce((s, t) => s + Number(t.tree_param?.num_nodes ?? 0), 0), attributes: l.attributes }, layers: trees.map((t, i) => ({ name: `tree ${t.id ?? i}`, type: 'tree', details: `${t.tree_param?.num_nodes ?? '?'} nodes, features ${[...new Set((t.split_indices ?? []) as number[])].slice(0, 30).join(' ')}` })) };
}
function catboost(b: Buffer): ModelRead {
  const n = b.readUInt32LE(4), m = Fb.root(b.subarray(8, 8 + n)), t = m.tab(1), kv = Object.fromEntries((m.tabs(2) ?? []).map((x) => [x.str(0), x.str(1)])), par = tryJson(kv.params), sizes = t ? t.ints(2) : [];
  return { info: { format: `CatBoost model (${m.str(0)})`, trees: sizes.length, depth: sizes.length ? Math.max(...sizes) : 0, dimensions: t?.i32(0, 1), features: t ? { numeric: t.tabs(5).length, categorical: t.tabs(4).length, one_hot: t.tabs(6).length, statistics: t.tabs(7).length } : undefined, feature_names: t ? cutList(t.tabs(5).map((f) => f.str(3) || `#${f.i32(2, f.i32(0, 0))}`), 200) : undefined, trained: kv.train_finish_time, version: cutText(kv.catboost_version_info, 400), loss: par?.loss_function?.type, parameters: par?.flat_params ?? par?.boosting_options, entries: Object.keys(kv) }, layers: sizes.map((s, i) => ({ name: `tree ${i}`, type: 'tree', details: `depth ${s}` })) };
}
const NCNN = 'AbsVal ArgMax BatchNorm Bias BNLL Concat Convolution Crop Deconvolution Dropout Eltwise ELU Embed Exp Flatten InnerProduct Input Log LRN MemoryData MVN Pooling Power PReLU Proposal Reduction ReLU Reshape ROIPooling Scale Sigmoid Slice Softmax Split SPP TanH Threshold Tile RNN LSTM BinaryOp UnaryOp ConvolutionDepthWise Padding Squeeze ExpandDims Normalize Permute PriorBox DetectionOutput Interp DeconvolutionDepthWise ShuffleChannel InstanceNorm Clip Reorg YoloDetectionOutput Quantize Dequantize Yolov3DetectionOutput PSROIPooling ROIAlign Packing Requantize Cast HardSigmoid SELU HardSwish Noop PixelShuffle DeepCopy Mish StatisticsPooling Swish Gemm GroupNorm LayerNorm Softplus GRU MultiHeadAttention GELU Convolution1D Pooling1D ConvolutionDepthWise1D Convolution3D ConvolutionDepthWise3D Pooling3D MatMul Deconvolution1D DeconvolutionDepthWise1D Deconvolution3D DeconvolutionDepthWise3D Einsum DeformableConv2D GLU Fold Unfold GridSample CumulativeSum CopyTo Erf Diag CELU Shrink RMSNorm Spectrogram InverseSpectrogram Flip SDPA RotaryEmbed SwiGLU'.split(' ');
function ncnn(b: Buffer): ModelRead {
  const layers: Layer[] = [], notes: string[] = [];
  let head: number[];
  if (b.readUInt32LE(0) === 7767517) {
    let p = 4; const i = () => { const v = b.readInt32LE(p); p += 4; return v; };
    head = [i(), i()];
    for (let k = 0; k < head[0] && p + 12 <= b.length; k++) { const t = i(), ni = i(), no = i(), ins = Array.from({ length: ni }, i), outs = Array.from({ length: no }, i), par: string[] = []; for (;;) { const id = i(); if (id === -233 || p >= b.length) break; if (id <= -23300) { const n = i(); par.push(`${-id - 23300}=[${Array.from({ length: n }, i).join(',')}]`); } else par.push(`${id}=${b.readInt32LE(p)}`), p += 4; } layers.push({ name: `#${k}`, type: NCNN[t] ?? (t & 256 ? `custom ${t & ~256}` : `type ${t}`), inputs: ins.join(', '), outputs: outs.join(', '), details: par.join(' ') }); }
    notes.push('binary form: the parameters are raw 32-bit values (integer or float, the file does not say which)');
  } else {
    const l = b.toString('utf8').trimStart().split(/\r?\n/), o = l[0].trim() === '7767517' ? 1 : 0; head = (l[o] ?? '').trim().split(/\s+/).map(Number);
    for (const x of l.slice(o + 1)) { const t = x.trim().split(/\s+/); if (t.length < 4) continue; const ni = Number(t[2]), no = Number(t[3]); layers.push({ name: t[1], type: t[0], inputs: t.slice(4, 4 + ni).join(', '), outputs: t.slice(4 + ni, 4 + ni + no).join(', '), details: t.slice(4 + ni + no).join(' ') }); }
  }
  if (layers.length !== head[0]) notes.push(`${head[0]} layers announced, ${layers.length} read`);
  return { info: { format: 'ncnn network', layers: layers.length, blobs: head[1], types: topCounts(count(layers.map((x) => x.type)), 100) }, layers, notes };
}
function darknet(s: string): ModelRead {
  const layers: Layer[] = []; let cur: string[] | null = null, net: string[] = [];
  for (const l of s.split(/\r?\n/)) { const t = l.replace(/[#;].*$/, '').trim(), m = t.match(/^\[(.+)\]$/); if (m) { cur = []; if (/^net(work)?$/.test(m[1])) net = cur; else { const d = cur; layers.push({ name: String(layers.length), type: m[1], get details() { return d.join(' '); } } as Layer); } } else if (t && cur) cur.push(t.replace(/\s*=\s*/, '=').replace(/\s*,\s*/g, ',')); }
  return { info: { format: 'Darknet network (cfg)', net: Object.fromEntries(net.map((x) => { const i = x.indexOf('='); return [x.slice(0, i), x.slice(i + 1)]; })), layers: layers.length, types: topCounts(count(layers.map((x) => x.type)), 100) }, layers };
}
function openvino(s: string): ModelRead {
  const head = s.match(/<net\b[^>]*>/)?.[0] ?? '', at = (t: string, k: string) => t.match(new RegExp(`\\b${k}="([^"]*)"`))?.[1] ?? '', layers: Layer[] = [], edges = new Map<string, string[]>();
  for (const m of s.matchAll(/<edge\b[^>]*>/g)) { const to = at(m[0], 'to-layer'); edges.set(to, [...(edges.get(to) ?? []), at(m[0], 'from-layer')]); }
  for (const m of s.matchAll(/<layer\b[^>]*>(?:\s*<data\b([^>]*)>)?/g)) { const t = m[0], id = at(t, 'id'); layers.push({ name: at(t, 'name') || id, type: at(t, 'type'), inputs: (edges.get(id) ?? []).join(', '), details: cutText((m[1] ?? '').replace(/\/$/, '').trim(), 400) }); }
  return { info: { format: `OpenVINO network (IR ${at(head, 'version')})`, name: at(head, 'name'), layers: layers.length, types: topCounts(count(layers.map((x) => x.type)), 100), inputs: layers.filter((l) => /^(Parameter|Input)$/.test(l.type)).map((l) => `${l.name} ${l.details ?? ''}`.trim()) }, layers, notes: ['the weights are in the .bin file next to this one'] };
}
function pmml(s: string): ModelRead {
  const kinds = ['TreeModel', 'RegressionModel', 'GeneralRegressionModel', 'NeuralNetwork', 'SupportVectorMachineModel', 'MiningModel', 'ClusteringModel', 'RuleSetModel', 'NaiveBayesModel', 'Scorecard', 'AssociationModel', 'NearestNeighborModel', 'TimeSeriesModel', 'GaussianProcessModel', 'BayesianNetworkModel', 'AnomalyDetectionModel', 'TextModel', 'SequenceModel', 'BaselineModel'], at = (t: string, k: string) => t.match(new RegExp(`\\b${k}="([^"]*)"`))?.[1];
  const layers = [...s.matchAll(new RegExp(`<(${kinds.join('|')})\\b[^>]*>`, 'g'))].map((m, i) => ({ name: at(m[0], 'modelName') ?? `#${i}`, type: m[1], details: [at(m[0], 'functionName'), at(m[0], 'algorithmName')].filter(Boolean).join(' ') }));
  return { info: { format: `PMML ${at(s.match(/<PMML\b[^>]*>/)?.[0] ?? '', 'version') ?? ''}`.trim(), application: at(s.match(/<Application\b[^>]*>/)?.[0] ?? '', 'name'), fields: cutList([...s.matchAll(/<DataField\b[^>]*>/g)].map((m) => `${at(m[0], 'name')} (${at(m[0], 'optype')} ${at(m[0], 'dataType')})`), 300), models: layers.length, types: topCounts(count(layers.map((l) => l.type)), 50) }, layers };
}
function tfjs(j0: any): ModelRead {
  const j = Array.isArray(j0) ? { weightsManifest: j0 } : j0;
  const w = (j.weightsManifest ?? []).flatMap((g: any) => g.weights ?? []), tensors: TensorRow[] = w.map((t: any) => ({ name: t.name, dims: (t.shape ?? []).join('×') || 'scalar', type: t.dtype, values: prod(t.shape ?? []) })), top = j.modelTopology ?? {}, files = (j.weightsManifest ?? []).flatMap((g: any) => g.paths ?? []);
  const common = { generated: j.generatedBy, converted: j.convertedBy, weight_files: files, tensors: tensors.length, parameters: tensors.reduce((s, t) => s + t.values, 0) };
  if (Array.isArray(j0)) return { info: { format: 'TensorFlow.js weights manifest', ...common }, tensors };
  if (top.node) { const layers: Layer[] = top.node.map((n: any) => ({ name: n.name, type: n.op, inputs: (n.input ?? []).join(', ') })); return { info: { format: 'TensorFlow.js graph model', ...common, nodes: layers.length, operators: topCounts(count(layers.map((l) => l.type)), 200) }, layers, tensors }; }
  const r = kerasRead(top.model_config ?? top, { format: 'TensorFlow.js layers model', ...common, keras: top.keras_version }, tensors);
  return r;
}
function mxnetSymbol(j: any): ModelRead {
  const nodes: any[] = j.nodes ?? [], layers = nodes.map((n, i) => ({ name: n.name ?? `#${i}`, type: n.op === 'null' ? 'variable' : n.op, inputs: (n.inputs ?? []).map((x: any) => nodes[x[0]]?.name).join(', '), details: cutText(Object.entries(n.attrs ?? n.attr ?? n.param ?? {}).map(([k, v]) => `${k}=${v}`).join(' '), 400) }));
  return { info: { format: 'MXNet network (symbol)', mxnet: j.attrs?.mxnet_version?.[1], nodes: layers.length, outputs: (j.heads ?? []).map((h: any) => nodes[h[0]]?.name), operators: topCounts(count(layers.filter((l) => l.type !== 'variable').map((l) => l.type)), 200) }, layers, risks: layers.some((l) => l.type === 'Custom') ? ['Custom operator: runs code of the application'] : [] };
}
function mxnetParams(b: Buffer): ModelRead {
  const T = ['float32', 'float64', 'float16', 'uint8', 'int32', 'int8', 'int64', 'bool', 'int16', 'uint16', 'uint32', 'uint64', 'bfloat16'], n = Number(b.readBigUInt64LE(16)), tensors: TensorRow[] = [];
  let p = 24;
  for (let i = 0; i < n; i++) {
    const mg = b.readUInt32LE(p); let dims: number[];
    if (mg === 0xf993fac9 || mg === 0xf993faca) { p += 4; const st = b.readInt32LE(p); p += 4; if (st > 0) throw new Error('MXNet: sparse tensor not read'); const nd = b.readInt32LE(p); p += 4; dims = Array.from({ length: Math.max(0, nd) }, () => { const v = Number(b.readBigInt64LE(p)); p += 8; return v; }); }
    else if (mg === 0xf993fac8) { p += 4; const nd = b.readUInt32LE(p); p += 4; dims = Array.from({ length: nd }, () => { const v = Number(b.readBigInt64LE(p)); p += 8; return v; }); }
    else { p += 4; dims = Array.from({ length: mg }, () => { const v = b.readUInt32LE(p); p += 4; return v; }); }
    p += 8; const t = T[b.readInt32LE(p)] ?? '?'; p += 4; const v = prod(dims), bytes = v * (WIDTH[t] ?? 4);
    tensors.push({ name: `#${i}`, dims: dims.join('×') || 'scalar', type: t, values: v, bytes, offset: p }); p += bytes;
  }
  const k = Number(b.readBigUInt64LE(p)); p += 8;
  for (let i = 0; i < k && i < tensors.length; i++) { const l = Number(b.readBigUInt64LE(p)); p += 8; tensors[i].name = b.toString('utf8', p, p + l); p += l; }
  return { info: { format: 'MXNet parameters', tensors: tensors.length, parameters: tensors.reduce((s, t) => s + t.values, 0) }, tensors };
}
function executorch(b: Buffer): ModelRead {
  const m = Fb.root(b), plans = m.tabs(1), layers: Layer[] = plans.flatMap((p) => p.tabs(6).map((o, i) => ({ name: `${p.str(0)} #${i}`, type: `${o.str(0)}${o.str(1) ? '.' + o.str(1) : ''}` })));
  return { info: { format: `ExecuTorch program (${b.toString('latin1', 4, 8)})`, version: m.u32(0), methods: plans.map((p) => ({ name: p.str(0), values: p.tabs(2).length, operators: p.tabs(6).length, delegates: p.tabs(7).map((d) => d.str(0)) })), segments: m.tabs(4).length, operators: topCounts(count(layers.map((l) => l.type)), 200) }, layers };
}
/** GGML files from before GGUF: LLaMA and Whisper headers, then the tensors. */
function ggml(b: Buffer): ModelRead {
  const mg = b.readUInt32LE(0), N: Record<number, string> = { 0x67676d6c: 'ggml', 0x67676d66: 'ggmf', 0x67676a74: 'ggjt', 0x67676c61: 'ggla (LoRA adapter)' }, kind = N[mg] ?? '?', ver = mg === 0x67676d6c ? 0 : b.readUInt32LE(4), T = ['F32', 'F16', 'Q4_0', 'Q4_1', 'Q4_2', 'Q4_3', 'Q5_0', 'Q5_1', 'Q8_0', 'Q8_1', 'Q2_K', 'Q3_K', 'Q4_K', 'Q5_K', 'Q6_K', 'Q8_K'], BL: Record<string, [number, number]> = { F32: [1, 4], F16: [1, 2], Q4_0: [32, 18], Q4_1: [32, 20], Q5_0: [32, 22], Q5_1: [32, 24], Q8_0: [32, 34], Q2_K: [256, 84], Q3_K: [256, 110], Q4_K: [256, 144], Q5_K: [256, 176], Q6_K: [256, 210] };
  let p = mg === 0x67676d6c ? 4 : 8;
  const i = () => { const v = b.readInt32LE(p); p += 4; return v; }, tensors: TensorRow[] = [], notes: string[] = [];
  const start = p, h = Array.from({ length: 7 }, i);
  const llama = h[0] > 1000 && h[0] < 1e6 && h[1] >= 128 && h[1] <= 32768 && h[3] > 0 && h[3] < 512 && h[4] > 0 && h[4] < 512;
  const info: any = { format: `GGML model (${kind}${ver ? `, version ${ver}` : ''}), from before GGUF` };
  if (llama) {
    Object.assign(info, { architecture: 'llama', vocabulary: h[0], embedding: h[1], heads: h[3], layers: h[4], type: h[6] });
    const words: string[] = [];
    for (let k = 0; k < h[0] && p + 4 < b.length; k++) { const n = i(); if (n < 0 || n > 1 << 16) { notes.push('vocabulary not read to the end'); break; } if (words.length < 40) words.push(b.toString('utf8', p, p + n)); p += n; if (kind !== 'ggml') p += 4; }
    info.first_tokens = words;
    while (p + 12 < b.length) { const nd = i(), nl = i(), t = i(); if (nd < 1 || nd > 4 || nl < 1 || nl > 256) { notes.push(`tensor list interrupted at 0x${(p - 12).toString(16)}`); break; } const dims = Array.from({ length: nd }, i), name = b.toString('utf8', p, p + nl); p += nl; if (mg === 0x67676a74) p = (p + 31) & ~31; const ty = T[t] ?? `type ${t}`, v = prod(dims), bl = BL[ty]; tensors.push({ name, dims: dims.join('×'), type: ty, values: v, bytes: bl ? (v / bl[0]) * bl[1] : undefined, offset: p }); if (!bl) { notes.push(`type ${ty} of unknown size: the following tensors cannot be located`); break; } p += (v / bl[0]) * bl[1]; }
    info.tensors = tensors.length; info.parameters = tensors.reduce((s, t) => s + t.values, 0);
  } else { p = start; const w = Array.from({ length: 11 }, i); if (w[0] > 50000 && w[0] < 53000 && w[1] === 1500) Object.assign(info, { architecture: 'whisper', vocabulary: w[0], audio: { context: w[1], state: w[2], heads: w[3], layers: w[4] }, text: { context: w[5], state: w[6], heads: w[7], layers: w[8] }, mel: w[9], type: w[10] }); else Object.assign(info, { first_values: w }), notes.push('architecture not recognized: header values given as they are'); }
  return { info, tensors, notes };
}
function rknn(b: Buffer): ModelRead {
  if (b.toString('latin1', 0, 8) === 'CYPTRKNN') return { info: { format: 'RKNN model (Rockchip NPU), encrypted', container: b.readUInt32LE(8), bytes: b.length }, notes: ['encrypted file: only the header can be read without the key of its author'] };
  const alone = b[0] === 0x7b, n = alone ? 0 : Number(b.readBigUInt64LE(16)), at = 32 + n, j = alone ? tryJson(b.toString('utf8')) : at < b.length ? jsonAt(b, b.indexOf('{', at)) : null;
  if (!j) return { info: { format: 'RKNN model (Rockchip NPU)', container: b.readUInt32LE(8), bytes: n }, notes: ['no readable description in this file'] };
  const nodes: any[] = j.nodes ?? j.graph ?? [], ts: any[] = j.const_tensor ?? j.norm_tensor ?? [];
  return { info: { format: 'RKNN model (Rockchip NPU)', name: j.name || undefined, version: j.version, platform: j.target_platform, original: j.ori_network_platform, generated_by: j.generator, inputs: cutList((j.norm_tensor ?? []).filter((t: any) => t.url && /input/i.test(t.url)).map((t: any) => t.url), 40), nodes: nodes.length, operators: topCounts(count(nodes.map((x) => x.op ?? x.type ?? x.left ?? '?')), 100) }, layers: nodes.map((x, i) => ({ name: x.name ?? x.uid ?? `#${i}`, type: x.op ?? x.type ?? '?' })), tensors: ts.filter((t) => Array.isArray(t.size)).map((t, i) => ({ name: t.url ?? t.name ?? `#${i}`, dims: t.size.join('×'), type: t.dtype?.vx_type ?? t.dtype?.qnt_type ?? '', values: prod(t.size) })) };
}
/** The JSON object that begins at `o`, up to its closing brace. */
function jsonAt(b: Buffer, o: number): any { let d = 0, q = false; for (let i = o; i < b.length; i++) { const c = b[i]; if (q) { if (c === 92) i++; else if (c === 34) q = false; continue; } if (c === 34) q = true; else if (c === 123) d++; else if (c === 125 && --d === 0) return tryJson(b.toString('utf8', o, i + 1)); } return null; }
/** XGBoost before version 2.1: fixed-size C structures written as they are. */
function xgbBinary(b: Buffer): ModelRead {
  let p = 136;
  const str = () => { const n = Number(b.readBigUInt64LE(p)); if (n > 4096) throw new Error('XGBoost: unreadable binary model'); p += 8; const s = b.toString('utf8', p, p + n); p += n; return s; };
  const info: any = { format: 'XGBoost model (binary, before 2.1)', base_score: b.readFloatLE(0), features: b.readUInt32LE(4), classes: b.readInt32LE(8), version: b.readUInt32LE(20) ? `${b.readUInt32LE(20)}.${b.readUInt32LE(24)}` : undefined };
  info.objective = str(); info.booster = str();
  const layers: Layer[] = [], notes: string[] = [];
  if (info.booster === 'gbtree' || info.booster === 'dart') {
    const n = b.readInt32LE(p); p += 160; let nodes = 0;
    for (let i = 0; i < n; i++) { const k = b.readInt32LE(p + 4); p += 148; if (k < 0 || p + k * 36 > b.length) { notes.push(`cut in tree ${i}`); break; } const f = new Set<number>(); let leaves = 0; for (let q = 0; q < k; q++) { const o = p + q * 20; if (b.readInt32LE(o + 4) === -1) leaves++; else f.add(b.readUInt32LE(o + 12) & 0x7fffffff); } nodes += k; p += k * 36; layers.push({ name: `tree ${i}`, type: 'tree', details: `${k} nodes, ${plural(leaves, 'leaf', 'leaves')}, features ${[...f].slice(0, 30).join(' ')}` }); }
    info.trees = n; info.nodes = nodes;
  } else notes.push(`the weights of a “${info.booster}” booster are not detailed in this format`);
  return { info, layers, notes };
}
const MNNOP: Record<number, string> = Object.fromEntries('0:AbsVal,QuantizedAdd,ArgMax,AsString,InstanceNorm,BatchToSpaceND,Copy,BinaryOp,Bnll,Cast,Concat,Const,Convolution,ConvolutionDepthwise,Crop,CropAndResize,ImageProcess,Deconvolution,DeconvolutionDepthwise,Dequantize,DetectionOutput,Dropout,Eltwise,ELU,Unique,Exp,ExpandDims,Fill,Flatten,Im2Col,Gather,GatherV2,Im2Seq,InnerProduct,Input,Interp,Log,LRN,LSTM,MatMul,MoE,NonMaxSuppression,NonMaxSuppressionV2,Normalize,Pack,Padding,Permute,Pooling,Power,PReLU,PriorBox,Proposal,QuantizedAvgPool,QuantizedBiasAdd,QuantizedConcat,QuantizedDepthwiseConv2D,QuantizedLogistic,RasterAndInterpolate,QuantizedMaxPool,Texture,RasterDiff,QuantizedReshape,QuantizedSoftmax,QuantizeMaxMin,QuantizeV2,Range,Rank,ReduceJoin,Reduction,ReLU,ReLU6,RequantizationRange,Requantize,Reshape,Resize,RNN,ROIPooling,Scale,Selu,Seq2Out,Shape,Sigmoid,Size,Slice,SliceTf,Softmax,SpaceToBatchND,SpatialProduct,Col2Im,Segment,Squeeze,StridedSlice,CastLike,StringSplit,StringToNumber,TanH,TfQuantizedConv2D,Threshold,Tile,TopKV2,Transpose,UnaryOp,Unpack,Where,Moments,RNNSequenceGRU,BatchMatMul,Unsqueeze,CosineSimilarity,DepthToSpace,SpaceToDepth,ReverseSequence,Pooling3D,Convolution3D,MatrixBandPart,GatherND,DetectionPostProcess,UnravelIndex,ScatterNd,OneHot,BroadcastTo,Dilation2D,Interp3D 128:Raster,ConvertTensor,ArgMin,LinSpace,RandomUniform,TensorArray,TensorArraySize,TensorArrayRead,TensorArrayWrite,TensorArrayGather,TensorArrayScatter,TensorArraySplit,TensorArrayConcat,LSTMBlockCell,Reverse,ROIAlign,RandomNormal,TensorArrayInsert,TensorArrayErase,EyeLike,CumSum,Det,CumProd,ScatterElements,GatherElements,Svd,Histogram,DynamicQuant,Stft 256:Plugin,Select,ZerosLike,Broastcast,SetDiff1D,ReluGrad,Identity,PoolGrad,SoftmaxGrad,Conv2DBackPropFilter,TrainableParam,BatchNorm,ConvTranspose3D,ZeroGrad 299:Attention,FmhaV2,Fmhca,SeqLen2Spatial,SplitGeLU,GroupNorm,LinearAttention,RoPE,FusedLinear,GatedRMSNorm,IndexedLinear 512:Extra,ConvInt8,Int8ToFloat,DepthwiseConvInt8 517:FloatToInt8,EltwiseInt8 600:While,If 603:LayerNorm,GridSample'.split(' ').flatMap((r) => { const [s, l] = r.split(':'); return l.split(',').map((v, i) => [Number(s) + i, v]); }));
function mnn(b: Buffer): ModelRead {
  const m = Fb.root(b), names: string[] = m.vstrs(7), io = (l: number[]) => l.map((i) => names[i] ?? String(i)).join(', '), layers: Layer[] = m.tabs(3).map((o, i) => ({ name: o.str(3) || `#${i}`, type: MNNOP[o.i32(5, 0)] ?? `op ${o.i32(5, 0)}`, inputs: io(o.ints(0)), outputs: io(o.ints(4)), ...(o.str(7) ? { details: `weights in ${o.str(7)}` } : {}) }));
  return { info: { format: 'MNN model', source: ['Caffe', 'TensorFlow', 'TensorFlow Lite', 'ONNX', 'TorchScript'][m.i8(6)] ?? m.i8(6), name: m.str(0) || undefined, outputs: m.vstrs(4), layers: layers.length, tensors: names.length, subgraphs: m.tabs(10).length || undefined, types: topCounts(count(layers.map((l) => l.type)), 200) }, layers };
}
/** Model of ONNX Runtime in its own format (FlatBuffers “ORTM”). */
function ort(b: Buffer): ModelRead {
  const r = Fb.root(b), m = r.tab(1), g = m?.tab(7); if (!m || !g) throw new Error('ORT: model absent');
  const tensors: TensorRow[] = g.tabs(0).map((t) => { const dims = t.longs(2); const type = OT[t.i32(3, 0)] ?? '?', v = prod(dims); return { name: t.str(0), dims: dims.join('×') || 'scalar', type, values: v, bytes: t.vec(4).n || undefined }; }), doms = new Set<string>();
  const layers: Layer[] = g.tabs(2).map((n, i) => { const d = n.str(2); if (d && !/^ai\.onnx(\.|$)/.test(d)) doms.add(d); return { name: n.str(0) || `#${i}`, type: d && d !== 'ai.onnx' ? `${d}.${n.str(5)}` : n.str(5), inputs: n.vstrs(8).join(', '), outputs: n.vstrs(9).join(', ') }; });
  return { info: { format: `ONNX Runtime model (ORT format ${r.str(0)})`, producer: `${m.str(2)} ${m.str(3)}`.trim() || undefined, description: m.str(6) || undefined, inputs: g.vstrs(5), outputs: g.vstrs(6), nodes: layers.length, operators: topCounts(count(layers.map((l) => l.type)), 200), tensors: tensors.length, parameters: tensors.reduce((s, t) => s + t.values, 0) }, tensors, layers, risks: doms.size ? [`operators outside the ONNX standard, provided by a native library: ${[...doms].join(', ')}`] : [] };
}
/** CNTK: a dictionary in Protobuf (version 2) or named UTF-16 sections (version 1). */
function cntk(b: Buffer): ModelRead {
  if (b[0] === 0x42) {
    let p = 0; const w = () => { let e = p; while (e + 1 < b.length && (b[e] || b[e + 1])) e += 2; const s = b.toString('utf16le', p, e); p = e + 2; return s; };
    let ver = 0, nodes = 0; const size = () => { const v = Number(b.readBigUInt64LE(p)); p += 8; return v; };
    if (w() !== 'BCN') throw new Error('CNTK: unknown header');
    if (w() === 'BVersion') { ver = size(); w(); nodes = size(); w(); } else nodes = size();
    // The BRelation section names every node and its inputs; the operator is written in front of the name in the node list
    const body = p, rel = b.lastIndexOf(Buffer.from('BRelation\0', 'utf16le')), layers = new Map<string, Layer>();
    if (rel > 0) { p = rel + 20; while (p < b.length) { const name = w(); if (name === 'ERelation' || !name || layers.size > 1_000_000) break; const n = size(); if (n > 4096) break; layers.set(name, { name, type: '?', inputs: Array.from({ length: n }, w).join(', ') }); } }
    for (let at = body; at < (rel < 0 ? b.length : rel); at += 1 << 26) for (const q of b.toString('latin1', at, Math.min(b.length, at + (1 << 26) + 4096)).matchAll(/((?:[A-Z]\0)(?:[A-Za-z0-9]\0){2,60})\0\0((?:[^\0]\0){1,260})\0\0/g)) {
      const l = layers.get(q[2].replace(/\0/g, '')); if (!l || l.type !== '?') continue;
      l.type = q[1].replace(/\0/g, '');
      if (l.type !== 'LearnableParameter') continue;
      const o = at + q.index! + q[0].length, k = b.subarray(o, o + 200).indexOf(Buffer.from('BMAT\0', 'utf16le')); if (k < 0) continue;
      p = o + k + 10; const el = size(); w(); p += 4; const r = size(), c = size(); l.details = `${r}×${c} float${el * 8}`;
    }
    const list = [...layers.values()], tensors: TensorRow[] = list.filter((l) => l.details).map((l) => { const [r, c] = l.details!.split(' ')[0].split('×').map(Number); return { name: l.name, dims: `${r}×${c}`, type: l.details!.split(' ')[1], values: r * c }; });
    const un = list.filter((l) => l.type === '?').length;
    return { info: { format: `CNTK model (version 1 format ${ver})`, nodes, inputs: list.filter((l) => /^(Sparse)?InputValue$|^(Sparse)?ImageInput$/.test(l.type)).map((l) => l.name), types: topCounts(count(list.map((l) => l.type)), 100), parameters: tensors.reduce((s, t) => s + t.values, 0) }, tensors, layers: list, notes: [...(list.length !== nodes ? [`${nodes} nodes announced, ${list.length} in the relations`] : []), ...(un ? [`operator of ${plural(un, 'node')} not found`] : [])] };
  }
  const val = (v: Pb, d: number): any => { switch (v.num(2)) { case 1: return !!v.num(3); case 2: return v.num(4) ?? 0; case 3: return v.num(5) ?? 0; case 4: return v.float(6) ?? 0; case 5: return v.float(7) ?? 0; case 6: return v.str(8); case 7: return `[${v.sub(9).nums(1).join('×')}]`; case 8: return `axis ${v.sub(10).str(2) || v.sub(10).num(1) || 0}`; case 9: return d > 40 ? '…' : v.sub(11).subs(1).map((x) => val(x, d + 1)); case 10: return d > 40 ? '…' : dict(v.sub(12), d + 1); case 11: { const a = v.sub(13); return { tensor: a.sub(3).nums(1), type: a.num(1) === 2 ? 'float64' : 'float32' }; } } return null; };
  const dict = (x: Pb, d: number): any => Object.fromEntries(x.map(2).map(([k, e]) => [k, val(new Pb(e), d)]));
  const root = dict(new Pb(b), 0), fns: any[] = root.primitive_functions ?? [], ins: any[] = root.inputs ?? [], names = new Map(ins.map((x) => [x.uid, x.name || x.uid]));
  const tensors = ins.filter((x) => x.value?.tensor).map((x) => { const dims: number[] = x.value.tensor; return { name: x.name || x.uid, dims: dims.join('×') || 'scalar', type: x.value.type, values: prod(dims) }; });
  const layers = fns.map((f) => ({ name: f.name || f.uid, type: String(f.uid ?? '').replace(/\d+$/, '') || `op ${f.op}`, inputs: (f.inputs ?? []).map((u: string) => names.get(u) ?? u).join(', '), details: cutText(Object.entries(f.attributes ?? {}).filter(([, v]) => typeof v !== 'object').map(([k, v]) => `${k}=${v}`).join(' '), 300) }));
  return { info: { format: 'CNTK model (version 2)', type: root.type, name: root.name || undefined, root: root.root ?? root.root_uid, inputs: ins.filter((x) => !x.value?.tensor).map((x) => `${x.name || x.uid} ${typeof x.shape === 'string' ? x.shape : ''}`.trim()), functions: layers.length, types: topCounts(count(layers.map((l) => l.type)), 100), parameters: tensors.reduce((s, t) => s + t.values, 0) }, tensors, layers };
}
function mlnet(files: FileOf[]): ModelRead {
  const F = files.map((f) => ({ ...f, path: f.path.replace(/\\/g, '/') })), ver = F.find((f) => /TrainingInfo\/Version\.txt$/.test(f.path))?.read().toString('utf8').trim(), notes: string[] = [], asms = new Set<string>();
  const layers = F.filter((f) => /(^|\/)Model\.key$/.test(f.path)).sort((a, b) => a.path.localeCompare(b.path, 'en', { numeric: true })).map((f) => { const b = f.read(), name = f.path.replace(/\/?Model\.key$/, '') || '(root)'; if (b.length < 0xac || b.toString('latin1', 0, 8) !== 'ML\0MODEL') { notes.push(`${f.path}: unknown header`); return { name, type: '?' }; } const z = (o: number, n: number) => b.toString('latin1', o, o + n).replace(/\0+$/, ''), at = (o: number) => Number(b.readBigUInt64LE(o)), v = (o: number) => b.readUInt32LE(o), asm = b.toString('utf16le', at(0x90), at(0x90) + v(0x98)), tab = at(0x20), n = at(0x28) / 8, chars = at(0x30), str: string[] = []; let from = 0; for (let k = 0; k < n && k < 10_000; k++) { const e = at(tab + k * 8); str.push(b.toString('utf16le', chars + from, chars + e)); from = e; } asms.add(asm.replace(/, Culture=.*$/, '')); return { name, type: z(0x50, 24) || z(0x40, 8).replace(/\0/g, ' '), details: cutText([`kind ${z(0x40, 8).replace(/\0/g, ' ')}`, str.length ? `columns ${str.join(', ')}` : ''].filter(Boolean).join(' · '), 400) }; });
  return { info: { format: 'ML.NET model', mlnet: ver, assemblies: [...asms], components: layers.length, types: topCounts(count(layers.map((l) => l.type)), 100) }, layers, notes };
}
function dl4j(files: FileOf[]): ModelRead {
  const g = (n: string) => files.find((f) => f.path === n), j = tryJson(g('configuration.json')?.read().toString('utf8')); if (!j) throw new Error('configuration.json is missing or unreadable');
  const one = (name: string, x: any): Layer => { const l = x?.layerConf?.layer ?? x?.layer ?? x, k = l && typeof l === 'object' ? (l['@class'] ?? (Object.keys(l).length === 1 ? Object.keys(l)[0] : x?.['@class'])) : undefined, body = l?.['@class'] ? l : (Object.values(l ?? {})[0] as any); return { name: body?.layerName ?? name, type: String(k ?? '?').split('.').pop()!, details: cutText(Object.entries(body ?? {}).filter(([q, v]) => /^(nin|nout|nIn|nOut|kernelSize|stride|padding|poolingType|units|size|activation|dropOut)$/.test(q) && v !== null).map(([q, v]) => `${q}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' '), 300) }; };
  const layers: Layer[] = Array.isArray(j.confs) ? j.confs.map((c: any, i: number) => one(`layer ${i}`, c)) : Object.entries<any>(j.vertices ?? {}).map(([n, v]) => ({ ...one(n, v), name: n, inputs: (j.vertexInputs?.[n] ?? []).join(', ') }));
  return { info: { format: 'Deeplearning4j model', kind: j.vertices ? 'computation graph' : 'multi-layer network', inputs: j.networkInputs, outputs: j.networkOutputs, layers: layers.length, types: topCounts(count(layers.map((l) => l.type)), 100), weights: files.filter((f) => /\.bin$/.test(f.path)).map((f) => `${f.path} (${plural(f.size, 'byte')})`) }, layers };
}
function caffe2(b: Buffer): ModelRead {
  const m = new Pb(b), layers = m.subs(2).map((o, i) => ({ name: o.str(3) || `#${i}`, type: o.str(4), inputs: o.strs(1).join(', '), outputs: o.strs(2).join(', '), details: cutText(o.subs(5).map((a) => `${a.str(1)}=${a.one(2) ? Number(a.float(2)!.toPrecision(6)) : a.one(3) ? a.num(3) : a.one(4) ? JSON.stringify(cutText(a.str(4), 60)) : a.nums(6).length ? `[${a.nums(6).slice(0, 12).join(', ')}]` : '…'}`).join(' '), 400) }));
  return { info: { format: 'Caffe2 network (NetDef)', name: m.str(1), inputs: cutList(m.strs(7), 100), outputs: m.strs(8), operators: topCounts(count(layers.map((l) => l.type)), 200), layers: layers.length }, layers, risks: layers.some((l) => /^Python/.test(l.type)) ? ['Python operator: runs a function of the program'] : [] };
}
function kerasMeta(b: Buffer): ModelRead {
  const nodes = new Pb(b).subs(1).map((n) => ({ id: n.num(3), path: n.str(4), kind: n.str(5) || n.str(4), json: tryJson(n.f.filter((x) => x.w === 2).map((x) => x.d.toString('utf8')).find((t) => t[0] === '{')) })), root = nodes.find((n) => n.json?.config?.layers) ?? nodes[0], r = kerasRead(root?.json ?? {}, { format: 'Keras metadata of a TensorFlow SavedModel', keras: root?.json?.keras_version ?? root?.json?.model_config?.keras_version, nodes: nodes.length }, []);
  return r;
}
/** Flax: MessagePack tree whose arrays are extensions of type 1. */
function flax(b: Buffer): ModelRead {
  const tensors: TensorRow[] = [], walk = (v: any, path: string, d: number): void => { if (d > 60 || !v || typeof v !== 'object') return; if (v.$ext === 1 && Buffer.isBuffer(v.data)) { const a = parseMsgpack(v.data), dims = (a[0] ?? []) as number[]; tensors.push({ name: path, dims: dims.join('×') || 'scalar', type: String(a[1]), values: prod(dims), bytes: a[2]?.length }); return; } if (Buffer.isBuffer(v) || v instanceof Date) return; for (const [k, x] of Object.entries(v)) walk(x, path ? `${path}.${k}` : k, d + 1); };
  walk(parseMsgpack(b), '', 0);
  return { info: { format: 'Flax state (MessagePack)', tensors: tensors.length, parameters: tensors.reduce((s, t) => s + t.values, 0) }, tensors };
}
/** torch.export (.pt2) and other PyTorch archives without data.pkl. */
function torchExport(files: FileOf[]): ModelRead {
  const j = files.filter((f) => /\.json$/.test(f.path) && f.size).map((f) => ({ path: f.path, j: tryJson(f.read().toString('utf8')) })).find((x) => x.j?.graph_module || x.j?.exported_program), gm = j?.j.graph_module ?? j?.j.exported_program?.graph_module;
  if (!gm) throw new Error(`PyTorch archive of an unknown kind: ${files.slice(0, 12).map((f) => f.path).join(', ')}`);
  const g = gm.graph ?? {}, sig = gm.signature ?? {}, vals = g.tensor_values ?? {}, arg = (a: any): string => { const v = a?.arg ?? a; if (!v || typeof v !== 'object') return String(v); const [k, x] = Object.entries<any>(v)[0] ?? []; return k === 'as_tensor' ? x?.name : k === 'as_tensors' ? `[${x.map((q: any) => q.name).join(', ')}]` : k === 'as_none' ? 'None' : typeof x === 'object' ? cutText(JSON.stringify(x), 80) : String(x); };
  const layers: Layer[] = (g.nodes ?? []).map((n: any, i: number) => ({ name: (n.outputs ?? []).map(arg).join(', ') || `#${i}`, type: String(n.target).replace(/^torch\.ops\./, ''), inputs: (n.inputs ?? []).map((x: any) => `${x.name}=${arg(x)}`).join(', ') }));
  const shape = (n: string) => { const t = vals[n] ?? vals[n]?.meta; return t ? `${n} [${(t.sizes ?? []).map((s: any) => s.as_int ?? s.as_expr?.expr_str ?? '?').join('×')}]` : n; };
  return { info: { format: 'PyTorch exported program (torch.export)', schema: j!.j.schema_version ? `${j!.j.schema_version.major}.${j!.j.schema_version.minor}` : undefined, torch: j!.j.torch_version, opset: j!.j.opset_version, inputs: (g.inputs ?? []).map((x: any) => shape(arg(x))), outputs: (g.outputs ?? []).map((x: any) => shape(arg(x))), parameters: (sig.input_specs ?? []).filter((x: any) => x.parameter || x.buffer).length, operators: topCounts(count(layers.map((l) => l.type)), 200), files: files.filter((f) => f.size).map((f) => f.path) }, layers };
}
function npzRead(files: FileOf[]): ModelRead {
  const notes: string[] = [], t = files.filter((f) => /\.npy$/.test(f.path)).map((f) => { try { const h = npy(f.read()), dims = h.shape === 'scalar' ? [] : String(h.shape).split('×').map(Number); return { name: f.path.replace(/\.npy$/, ''), dims: h.shape, type: h.type, values: prod(dims), bytes: h.bytes }; } catch (e: any) { notes.push(`${f.path}: ${e.message}`); return null; } }).filter((x): x is NonNullable<typeof x> => !!x);
  return { info: { format: 'NumPy arrays (.npz)', arrays: t.length, values: t.reduce((s, x) => s + x.values, 0) }, tensors: t, notes };
}

/** Types that `readModel` accepts, with the name shown to the user. */
export const MODEL_TYPES: Record<string, string> = { mnn: 'MNN', ort: 'ONNX Runtime (ORT)', cntk: 'CNTK', mlnet: 'ML.NET', dl4j: 'Deeplearning4j', caffe2: 'Caffe2', caffe2text: 'Caffe2 (text)', onnxtext: 'ONNX (text)', paddlejson: 'PaddlePaddle (PIR)', paddletext: 'PaddlePaddle (text)', nbg: 'Vivante NBG', tfrecord: 'TensorBoard events and TFRecord', kerasmeta: 'Keras metadata', flax: 'Flax', xgbtext: 'XGBoost (text dump)', gguf: 'GGUF', ggml: 'GGML', safetensors: 'safetensors', onnx: 'ONNX', tflite: 'TensorFlow Lite', pt: 'PyTorch', t7: 'Torch7', pickle: 'pickle (PyTorch, scikit-learn, joblib)', keras: 'Keras', kerasjson: 'Keras architecture', hdf5: 'Keras HDF5', coreml: 'Core ML', mlpackage: 'Core ML package', tfmodel: 'TensorFlow', tftext: 'TensorFlow (text)', tfjs: 'TensorFlow.js', caffe: 'Caffe', caffetext: 'Caffe (prototxt)', paddle: 'PaddlePaddle', sentencepiece: 'SentencePiece', lightgbm: 'LightGBM', xgboost: 'XGBoost', catboost: 'CatBoost', ncnn: 'ncnn', darknet: 'Darknet', openvino: 'OpenVINO', pmml: 'PMML', mxnetsym: 'MXNet', mxnetpar: 'MXNet parameters', executorch: 'ExecuTorch', rknn: 'RKNN', npz: 'NumPy archive' };
/** Reads a model of any supported format. `files` gives the content of the ZIP-based ones. */
export function readModel(b: Buffer, type: string, files?: () => FileOf[]): ModelRead {
  const s = () => b.toString('utf8').replace(/^\ufeff/, '');
  const list = (r: any): ModelRead => { const { list: l, ...info } = r; return { info, tensors: l.map((t: any) => ({ ...t, values: t.values ?? (/^[\d×]+$/.test(t.dims) ? prod(String(t.dims).split('×').map(Number)) : 1) })) }; };
  switch (type) {
    case 'gguf': return list(parseGguf(b));
    case 'safetensors': return list(parseSafetensors(b));
    case 'tflite': { const r = tflite(b); return { layers: r.ops, info: (({ list: _l, ops: _o, ...i }) => { void _l; void _o; return i; })(r), tensors: r.list.map((t: any) => ({ name: t.name, dims: t.dims || 'scalar', type: t.type, values: t.dims ? prod(String(t.dims).split('×').map(Number)) : 1, bytes: t.weight || undefined })) }; }
    case 'ggml': return ggml(b);
    case 'onnx': return onnx(b);
    case 'coreml': return coreml(b);
    case 'mlpackage': { const f = files!().find((x) => /\.mlmodel$/.test(x.path)); if (!f) throw new Error('No .mlmodel in this package.'); const r = coreml(f.read()); return { ...r, info: { ...r.info, weights: files!().filter((x) => /weights?\//.test(x.path) && x.size).map((x) => `${x.path} (${plural(x.size, 'byte')})`) } }; }
    case 'tfmodel': return tensorflow(b);
    case 'tftext': return tensorflowText(s());
    case 'tfjs': return tfjs(JSON.parse(s()));
    case 'caffe': return caffe(b);
    case 'caffetext': return caffeText(s());
    case 'paddle': return paddle(b);
    case 'sentencepiece': return sentencePiece(b);
    case 'kerasjson': return kerasRead(JSON.parse(s()), { format: 'Keras architecture (JSON)' }, []);
    case 'keras': return kerasZip(files!());
    case 'hdf5': { const r = kerasH5(b); if (r) return r; const h = hdf5(b, 1_000_000), t = h5Tensors(h); return { info: { format: `${h.format}, arrays without an architecture`, groups: h.groups, arrays: t.length, values: t.reduce((s, x) => s + x.values, 0) }, tensors: t, notes: ['not a Keras model: no model_config or layer_names attribute'] }; }
    case 'pt': { const f = files!(); return f.some((x) => /(^|\/)data\.pkl$/.test(x.path)) ? torchZip(f) : torchExport(f); }
    case 'mnn': return mnn(b);
    case 'ort': return ort(b);
    case 'cntk': return cntk(b);
    case 'mlnet': return mlnet(files!());
    case 'dl4j': return dl4j(files!());
    case 'caffe2': return caffe2(b);
    case 'caffe2text': return netText(s(), 'Caffe2 network (text)', 'op', 'input', 'output');
    case 'onnxtext': return netText(s(), 'ONNX model (text)', 'node', 'input', 'output');
    case 'paddlejson': return paddleJson(JSON.parse(s()));
    case 'paddletext': { const { tree, errors } = textProto(s()), bl = tAll(tree, 'blocks'), io = (o: Txt, k: string) => tAll(o, k).map((x) => `${tStr(x, 'parameter')}=${tStrs(x, 'arguments').join('+')}`).join(', '), layers = bl.flatMap((q, i) => tAll(q, 'ops').map((o, k) => ({ name: `${bl.length > 1 ? `block ${i} ` : ''}#${k}`, type: tStr(o, 'type'), inputs: io(o, 'inputs'), outputs: io(o, 'outputs') }))); return { info: { format: 'PaddlePaddle program (text)', blocks: bl.length, variables: bl.reduce((n, q) => n + tAll(q, 'vars').length, 0), operators: topCounts(count(layers.map((l) => l.type)), 200), layers: layers.length }, layers, notes: errors ? [`${plural(errors, 'unbalanced brace')}: the end of the file may be missing`] : [] }; }
    case 'nbg': return { info: { format: 'Vivante NPU network (NBG)', name: b.toString('latin1', 12, 76).replace(/\0[\s\S]*$/, ''), version: `0x${b.readUInt32LE(4).toString(16)}`, target: `0x${b.readUInt32LE(8).toString(16)}`, layers: b.readUInt32LE(76), operations: b.readUInt32LE(80) }, notes: ['compiled commands for the accelerator: only the header is read'] };
    case 'tfrecord': return { info: tfRecords(b) };
    case 'kerasmeta': return kerasMeta(b);
    case 'flax': return flax(b);
    case 'xgbtext': { const t = s(), l = [...t.matchAll(/^booster\[(\d+)\]:?/gm)]; return { info: { format: 'XGBoost trees (text dump)', trees: l.length, leaves: (t.match(/\bleaf=/g) ?? []).length, features: [...new Set([...t.matchAll(/\[([^\]<]+)</g)].map((m) => m[1]))].slice(0, 300) }, layers: l.map((m, i) => ({ name: `tree ${m[1]}`, type: 'tree', details: `${(t.slice(m.index, l[i + 1]?.index).match(/\bleaf=/g) ?? []).length} leaves` })) }; }
    case 't7': return torch7(b);
    case 'pickle': return pickleModel(b);
    case 'lightgbm': return lightgbm(s());
    case 'xgboost': return xgboost(b);
    case 'catboost': return catboost(b);
    case 'ncnn': return ncnn(b);
    case 'darknet': return darknet(s());
    case 'openvino': return openvino(s());
    case 'pmml': return pmml(s());
    case 'mxnetsym': return mxnetSymbol(JSON.parse(s()));
    case 'mxnetpar': return mxnetParams(b);
    case 'executorch': return executorch(b);
    case 'rknn': return rknn(b);
    case 'npz': return npzRead(files!());
    case 'gzip': return readModel(gunzipSync(b), 'pickle');
    case 'zlib': return readModel(inflateSync(b), 'pickle');
  }
  throw new Error(`“${type}” is not a model format. Read: ${Object.values(MODEL_TYPES).join(', ')}.`);
}
