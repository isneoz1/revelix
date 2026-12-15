// Recognition of the machine-learning models that have no signature: Protobuf messages by their fields, text by its
// first lines. Light on purpose: every file that is identified goes through here.

import { crc32c } from '../archive/crc.ts';

// ---------- Protobuf, one level at a time ----------
export interface F { n: number; w: number; v: bigint; d: Buffer; cut?: boolean }
/** The fields of a message; stops at the first inconsistency (`bad` tells it). */
export class Pb {
  f: F[] = []; bad = false; cut = false;
  constructor(b: Buffer, max = 2_000_000) {
    let p = 0;
    const vi = (): bigint => { let r = 0n, s = 0n; for (let i = 0; i < 10; i++) { if (p >= b.length) { this.bad = true; return 0n; } const x = b[p++]; r |= BigInt(x & 0x7f) << s; if (x < 0x80) return r; s += 7n; } this.bad = true; return 0n; };
    while (p < b.length && !this.bad && this.f.length < max) {
      const k = vi(), n = Number(k >> 3n), w = Number(k & 7n);
      if (this.bad || n === 0 || n > 536870911) { this.bad = true; break; }
      if (w === 0) { const v = vi(); if (!this.bad) this.f.push({ n, w, v, d: EMPTY }); }
      else if (w === 1) { if (p + 8 > b.length) { this.bad = true; break; } this.f.push({ n, w, v: b.readBigUInt64LE(p), d: b.subarray(p, p + 8) }); p += 8; }
      else if (w === 5) { if (p + 4 > b.length) { this.bad = true; break; } this.f.push({ n, w, v: BigInt(b.readUInt32LE(p)), d: b.subarray(p, p + 4) }); p += 4; }
      else if (w === 2) { const l = Number(vi()); if (this.bad) break; if (p + l > b.length) { this.f.push({ n, w, v: 0n, d: b.subarray(p), cut: true }); this.cut = true; break; } this.f.push({ n, w, v: 0n, d: b.subarray(p, p + l) }); p += l; }
      else { this.bad = true; break; }
    }
  }
  all(n: number): Buffer[] { return this.f.filter((x) => x.n === n && x.w === 2).map((x) => x.d); }
  subs(n: number): Pb[] { return this.all(n).map((d) => new Pb(d)); }
  one(n: number): F | undefined { return this.f.find((x) => x.n === n); }
  has(n: number, w: number): boolean { return this.f.some((x) => x.n === n && x.w === w); }
  sub(n: number): Pb { const d = this.f.find((x) => x.n === n && x.w === 2)?.d; return new Pb(d ?? EMPTY); }
  str(n: number): string { return this.f.find((x) => x.n === n && x.w === 2)?.d.toString('utf8') ?? ''; }
  strs(n: number): string[] { return this.all(n).map((d) => d.toString('utf8')); }
  num(n: number): number | undefined { const x = this.f.find((q) => q.n === n); return x && x.w !== 2 ? Number(BigInt.asIntN(64, x.v)) : undefined; }
  /** Repeated integers, packed or not. */
  nums(n: number): number[] { const o: number[] = []; for (const x of this.f) { if (x.n !== n) continue; if (x.w !== 2) { o.push(Number(BigInt.asIntN(64, x.v))); continue; } let p = 0; while (p < x.d.length) { let r = 0n, s = 0n; for (;;) { const c = x.d[p++]; if (c === undefined) return o; r |= BigInt(c & 0x7f) << s; s += 7n; if (c < 0x80) break; } o.push(Number(BigInt.asIntN(64, r))); } } return o; }
  float(n: number): number | undefined { const x = this.f.find((q) => q.n === n); return x?.w === 5 ? x.d.readFloatLE(0) : x?.w === 1 ? x.d.readDoubleLE(0) : undefined; }
  /** A map<string, message>. */
  map(n: number): [string, Buffer][] { return this.subs(n).map((e) => [e.str(1), e.f.find((x) => x.n === 2)?.d ?? EMPTY]); }
}
export const EMPTY = Buffer.alloc(0);
const isName = (s: string) => /^[\w./:;<>,@+ $\-[\]()|*#^~=%]+$/.test(s);
export const CORE: Record<number, string> = { 200: 'pipeline classifier', 201: 'pipeline regressor', 202: 'pipeline', 300: 'generalized linear regressor', 301: 'support vector regressor', 302: 'tree ensemble regressor', 303: 'neural network regressor', 304: 'Bayesian probit regressor', 400: 'generalized linear classifier', 401: 'support vector classifier', 402: 'tree ensemble classifier', 403: 'neural network classifier', 404: 'k-nearest neighbors classifier', 500: 'neural network', 501: 'item similarity recommender', 502: 'ML program', 555: 'custom model', 556: 'linked model', 560: 'class confidence thresholding', 600: 'one-hot encoder', 601: 'imputer', 602: 'feature vectorizer', 603: 'dictionary vectorizer', 604: 'scaler', 606: 'categorical mapping', 607: 'normalizer', 609: 'array feature extractor', 610: 'non-maximum suppression', 900: 'identity', 2000: 'text classifier', 2001: 'word tagger', 2002: 'vision feature print', 2003: 'sound analysis preprocessing', 2004: 'gazetteer', 2005: 'word embedding', 2006: 'audio feature print', 3000: 'serialized model' };
const opName = (s: string) => /^[A-Za-z_][\w>.:/-]{0,120}$/.test(s);
export const isTfNode = (d: Buffer) => { const s = new Pb(d, 40); return !s.bad && isName(s.str(1)) && opName(s.str(2)) && s.f.every((x) => x.n <= 7); };

/** Model format of a Protobuf file, recognized by its structure. `null` when the file is anything else. */
export function protoKind(b: Buffer): { type: string; desc: string } | null {
  if (b.length < 12 || ![0x08, 0x0a, 0x12, 0x1a, 0x22].includes(b[0])) return null;
  const t = new Pb(b, 100_000), part = b.length === 1 << 20; // a folder inventory reads only the first MiB
  if ((t.bad || t.cut) && !part) return null;
  if (t.f.length < 1) return null;
  const v = t.one(1)?.w === 0 ? t.num(1)! : -1, ns = new Set(t.f.map((x) => x.n));
  if (v >= 1 && v <= 60) {
    if (t.has(7, 2)) { const g = new Pb(t.one(7)!.d, 64); if ((!g.bad || part) && g.f.length && g.f.every((x) => [1, 2, 5, 10, 11, 12, 13, 14, 15, 16].includes(x.n)) && [...ns].every((n) => [1, 2, 3, 4, 5, 6, 7, 8, 14, 20, 25, 26].includes(n))) return { type: 'onnx', desc: 'ONNX model' }; }
    const kind = [...ns].find((n) => CORE[n]);
    if (kind && t.has(2, 2) && [...ns].every((n) => n === 1 || n === 2 || n === 10 || CORE[n])) return { type: 'coreml', desc: `Core ML model (${CORE[kind]})` };
    if (t.has(2, 2) && [...ns].every((n) => n <= 2) && /^(primitive_functions|inputs|root|root_uid|uid|type|version|name|user_defined_state)$/.test(t.sub(2).str(1))) return { type: 'cntk', desc: 'CNTK model' };
    if (v <= 2 && t.has(2, 2) && [...ns].every((n) => n <= 2)) { const m = t.sub(2); if (m.f.some((x) => x.n === 1 || x.n === 2 || x.n === 5)) return { type: 'tfmodel', desc: 'TensorFlow SavedModel' }; }
  }
  const first = t.f.find((x) => x.n === 1 && x.w === 2)?.d;
  // SavedMetadata of Keras: nodes with their JSON description
  if (first && [...ns].every((n) => n === 1)) { const s = new Pb(first, 12); if (!s.bad && s.f.some((x) => x.w === 2 && x.d[0] === 0x7b && x.d.includes('"class_name"')) && s.strs(5).concat(s.strs(4)).some((q) => /^_tf_keras/.test(q))) return { type: 'kerasmeta', desc: 'Keras metadata (SavedModel)' }; }
  if (t.has(2, 2) && [...ns].every((n) => n <= 8)) { const o = new Pb(t.f.find((x) => x.n === 2 && x.w === 2)!.d, 64); if (!o.bad && o.one(4)?.w === 2 && /^[A-Z]\w+$/.test(o.str(4)) && (o.has(1, 2) || o.has(2, 2)) && o.f.every((x) => x.n <= 9) && t.f.every((x) => x.n !== 1 || !x.d.length || isName(x.d.toString('utf8')))) return { type: 'caffe2', desc: 'Caffe2 network' }; }
  if (first && isTfNode(first) && [...ns].every((n) => n <= 5)) return { type: 'tfmodel', desc: 'TensorFlow graph (GraphDef)' };
  if (t.has(2, 2) && [...ns].every((n) => n <= 7)) { const g = new Pb(t.one(2)!.d, 64), n0 = g.f.find((x) => x.n === 1 && x.w === 2)?.d; if (n0 && isTfNode(n0)) return { type: 'tfmodel', desc: 'TensorFlow graph and checkpoint description (MetaGraphDef)' }; }
  if (first && [...ns].every((n) => n <= 5)) {
    const s = new Pb(first, 8);
    if (!s.bad && s.f.length >= 2 && s.f.every((x) => x.n <= 3) && s.one(1)?.w === 2 && (s.one(2)?.w === 5 || (s.one(3)?.w === 0 && /^<(unk|s|pad)>$/.test(s.str(1))))) return { type: 'sentencepiece', desc: 'SentencePiece tokenizer' };
    if (s.one(1)?.w === 0 && s.one(2)?.w === 0 && s.has(3, 2) && (t.has(4, 2) || t.has(5, 2) || s.has(4, 2))) return { type: 'paddle', desc: 'PaddlePaddle program' };
  }
  const layer = t.f.find((x) => (x.n === 100 || x.n === 2) && x.w === 2)?.d;
  if (layer && [...ns].every((n) => n <= 8 || n === 100)) { const l = new Pb(layer, 40), old = !t.has(100, 2); if (!l.bad && (old ? l.f.some((x) => x.n === 5 && x.w === 0) && isName(l.str(4)) : isName(l.str(1)) && opName(l.str(2)))) return { type: 'caffe', desc: 'Caffe model (caffemodel)' }; }
  return null;
}
/** Other binary models without a signature: framed records, FlatBuffers without an identifier, named sections. */
export function binaryModelKind(b: Buffer, ext: string): { type: string; desc: string } | null {
  if (b.length >= 16) {
    // TFRecord: the length of the first record carries its own masked checksum
    const n = b.readUInt32LE(0), hi = b.readUInt32LE(4);
    if (!hi && n > 0 && n < 1 << 30 && 16 + n <= Math.max(b.length, 1 << 20)) { const c = crc32c(b.subarray(0, 8)), m = (((c >>> 15) | (c << 17)) + 0xa282ead8) >>> 0; if (m === b.readUInt32LE(8)) return { type: 'tfrecord', desc: b.indexOf('brain.Event:') > 0 && b.indexOf('brain.Event:') < 64 ? 'TensorBoard events' : 'TFRecord' }; }
  }
  if (ext === 'mnn' && b.length > 32) { const r = b.readUInt32LE(0); if (r >= 4 && r < 4096 && r + 4 < b.length) { const v = r - b.readInt32LE(r); if (v >= 4 && v + 2 < b.length && b.readUInt16LE(v) >= 8 && b.readUInt16LE(v) <= 64) return { type: 'mnn', desc: 'MNN model' }; } }
  // Torch7: a table or an object whose class follows (“V 1”, then its name)
  const head = b.toString('latin1', 0, 400);
  if (/^[34]\n\d+\n/.test(head) && /\nV 1\n\d+\n[\w.]+\n/.test(head)) return { type: 't7', desc: 'Torch7 model (text)' };
  if ((b[0] === 3 || b[0] === 4) && !b[1] && !b[2] && !b[3] && /\x03\0\0\0V 1[\x01-\x40]\0\0\0[\w.]+/.test(head)) return { type: 't7', desc: 'Torch7 model (binary)' };
  if (/^(mpk|msgpack|flax)$/.test(ext) && b[0] >= 0x81 && b[0] <= 0xdf && b.includes('float')) return { type: 'flax', desc: 'Flax state (MessagePack)' };
  return null;
}
/** Model format of a text file. */
export function textModelKind(s: string, ext: string): { type: string; desc: string } | null {
  const t = s.trimStart();
  if (/^(7767517\r?\n)?\d+ \d+\s*\r?\nInput\s+\S+\s+0 1 /.test(t) || /^7767517\r?\n\d+ \d+/.test(t)) return { type: 'ncnn', desc: 'ncnn network' };
  if (/^(tree|boosting_type[^\n]*)\r?\nversion=v\d/.test(t)) return { type: 'lightgbm', desc: 'LightGBM model' };
  if (/^booster\[\d+\]:?\s*\n\s*0:\[/.test(t)) return { type: 'xgbtext', desc: 'XGBoost trees (text dump)' };
  if (/^(?:[#;][^\n]*\n\s*)*\[(net|network)\]\s*\n/.test(t) || (ext === 'cfg' && /^(?:[#;][^\n]*\n\s*)*\[convolutional\]/.test(t))) return { type: 'darknet', desc: 'Darknet network (cfg)' };
  if (/^(?:<\?xml[^>]*>\s*)?(?:<!--[\s\S]{0,2000}?-->\s*)?<net\s[^>]*\bversion="\d+"/.test(t)) return { type: 'openvino', desc: 'OpenVINO network (IR)' };
  if (/^(?:<\?xml[^>]*>\s*)?<PMML\b/.test(t)) return { type: 'pmml', desc: 'PMML model' };
  if (/^(?:#[^\n]*\n\s*)*(?:name\s*:\s*"[^"\n]*"\s*)?op\s*\{/.test(t) && /\btype\s*:\s*"/.test(t)) return { type: 'caffe2text', desc: 'Caffe2 network (text)' };
  if (/^(?:#[^\n]*\n\s*)*(?:ir_version\s*:\s*\d+)/.test(t) && /\bop_type\s*:|producer_name\s*:/.test(s)) return { type: 'onnxtext', desc: 'ONNX model (text)' };
  if (/^blocks\s*\{\s*idx\s*:/.test(t)) return { type: 'paddletext', desc: 'PaddlePaddle program (text)' };
  if (/^(?:#[^\n]*\n\s*)*(?:node\s*\{|saved_model_schema_version\s*:|meta_info_def\s*\{|graph_def\s*\{|meta_graphs\s*\{)/.test(t)) return { type: 'tftext', desc: 'TensorFlow graph (text)' };
  if (/^(?:#[^\n]*\n\s*)*(?:name\s*:\s*(?:"[^"\n]*"|'[^'\n]*')\s*)?(?:(?:#[^\n]*\n|input\s*:|input_dim\s*:|input_shape\s*\{|force_backward\s*:|state\s*\{)[\s\S]{0,400})?\s*layers?\s*\{/.test(t) && /\btype\s*:/.test(t)) return { type: 'caffetext', desc: 'Caffe network (prototxt)' };
  if (/^3\n\d+\n3\nV 1\n\d+\n\w|^4\n\d+\n3\nV 1\n\d+\n\w/.test(t)) return { type: 't7', desc: 'Torch7 model (text)' };
  if (/^\[\s*\{\s*"(weights|paths)"\s*:/.test(t) && /"dtype"\s*:/.test(s)) return { type: 'tfjs', desc: 'TensorFlow.js weights manifest' };
  if (t[0] === '{') {
    if (/^\{\s*"target_platform"\s*:/.test(t) && /"(network_platform|ori_network_platform|const_tensor|norm_tensor)"\s*:/.test(s)) return { type: 'rknn', desc: 'RKNN network description (JSON)' };
    if (/^\{\s*"base_code"\s*:\s*\{[^}]*"magic"\s*:\s*"pir"/.test(t)) return { type: 'paddlejson', desc: 'PaddlePaddle program (PIR)' };
    if (/^\{\s*"learner"\s*:\s*\{/.test(t)) return { type: 'xgboost', desc: 'XGBoost model (JSON)' };
    if (/"weightsManifest"\s*:|"modelTopology"\s*:/.test(s)) return { type: 'tfjs', desc: 'TensorFlow.js model' };
    if (/^\{\s*"(class_name|module|config|backend|keras_version)"\s*:/.test(t) && /"class_name"\s*:\s*"(Model|Sequential|Functional)"/.test(s)) return { type: 'kerasjson', desc: 'Keras architecture (JSON)' };
    if (/"nodes"\s*:\s*\[/.test(s) && /"op"\s*:\s*"(null|[A-Z]\w+|_\w+|elemwise\w*)"/.test(s) && /"(inputs|attrs?|param)"\s*:/.test(s) && (ext === 'json' && /"arg_nodes"|"op"\s*:\s*"null"/.test(s))) return { type: 'mxnetsym', desc: 'MXNet network (symbol)' };
  }
  return null;
}

