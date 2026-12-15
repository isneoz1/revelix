// AI models and pickles: recognition, structure, embedded code, and what loading the file would run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { call, cat, data, put, text, u16, u32, u64, zip } from './helpers.ts';

// ---------- Small Protobuf writer ----------
const vint = (n: number): Buffer => { const r: number[] = []; let v = n; do { r.push((v & 127) | (v > 127 ? 128 : 0)); v = Math.floor(v / 128); } while (v); return Buffer.from(r); };
const F = (n: number, v: number | string | Buffer): Buffer => (typeof v === 'number' ? cat(vint(n << 3), vint(v)) : cat(vint((n << 3) | 2), vint(Buffer.from(v as any).length), Buffer.from(v as any)));
const f32 = (n: number, v: number): Buffer => { const b = Buffer.alloc(4); b.writeFloatLE(v); return cat(vint((n << 3) | 5), b); };

test('pickle: a call to os.system is named, nothing is executed, the Python source is rebuilt', async () => {
  const p = put('m/evil.pkl', "cos\nsystem\n(S'echo hi'\ntR.");
  assert.match((await data('identify', { target: p })).type, /^pickle/);
  const d = await data('decode', { target: p });
  assert.match(d.verdict, /can do more than build data: .*system runs a system command/);
  assert.equal(d.calls[0].can, 'runs a system command');
  const src = await text('model', { target: p, view: 'source' });
  assert.match(src, /import os/);
  assert.match(src, /os\.system\('echo hi'\)/);
});

test('pickle: plain data gets a clean verdict, protocols 2 to 5 are recognized', async () => {
  // {'a': 1, 'b': [1.5, True]} in protocol 4, with a frame and memoization
  const body = cat([0x7d, 0x94, 0x28, 0x8c, 1], 'a', [0x94, 0x4b, 1, 0x8c, 1], 'b', [0x94, 0x5d, 0x94, 0x28, 0x47, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0, 0x88, 0x65, 0x75, 0x2e]);
  const p = put('m/plain.pkl', cat([0x80, 4, 0x95], u64(body.length), body)), d = await data('decode', { target: p });
  assert.match(d.format, /protocol 4/);
  assert.match(d.verdict, /^Only plain data/);
  assert.deepEqual(d.content, { a: 1, b: [1.5, true] });
});

test('pickle: an eval reached through builtins.getattr and an object left on the stack are both said', async () => {
  const p = put('m/hidden.pkl', cat([0x80, 2], "cbuiltins\ngetattr\ncbuiltins\nobject\nX", u32(8), '__init__', [0x86, 0x52], 'K\x01', '.'));
  const d = await data('decode', { target: p });
  assert.match(d.verdict, /can reach any function through its name/);
  assert.match(JSON.stringify(d.anomalies), /left on the stack/);
});

test('joblib: raw array values and a nested pickle inside the stream do not stop the reading', async () => {
  const s = (t: string) => cat('X', u32(t.length), t), wrap = (dt: Buffer, n: number, raw: Buffer) => cat('cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81}(', s('subclass'), 'cnumpy\nndarray\n', s('shape'), 'K', [n], [0x85], s('order'), s('C'), s('dtype'), 'cnumpy\ndtype\n', s(dt.toString('latin1')), [0x89, 0x88, 0x87, 0x52], 'ub', raw);
  const floats = cat(...[1, 2, 3].map((v) => { const b = Buffer.alloc(8); b.writeDoubleLE(v); return b; })), nested = cat([0x80, 2], ']', s('inner'), 'a.');
  const p = put('m/j.joblib', cat([0x80, 2], '}(', s('x'), wrap(Buffer.from('f8'), 3, floats), s('o'), wrap(Buffer.from('O8'), 1, nested), 'u.'));
  const d = await data('decode', { target: p }); assert.equal(d.tensors, 2); assert.equal(d.anomalies, undefined);
  const { pickleListing } = await import('../src/formats/pickle.ts'), { readFileSync } = await import('node:fs'), l = pickleListing(readFileSync(p));
  assert.match(l.join('\n'), /24 bytes of array values/); assert.match(l.join('\n'), /nested pickle/); assert.match(l[l.length - 1], /STOP$/);
});

test('ZIP64 record although the 32-bit fields are valid (every PyTorch file): the archive opens', async () => {
  const z = zip({ 'net/data.pkl': cat('\x80\x02}q\x00.'), 'net/version': '3\n' }, true), end = z.length - 22, n = z.readUInt16LE(end + 10), size = z.readUInt32LE(end + 12), off = z.readUInt32LE(end + 16);
  const rec = cat('PK\x06\x06', u64(44), u16(45), u16(45), u32(0), u32(0), u64(n), u64(n), u64(size), u64(off)), loc = cat('PK\x06\x07', u32(0), u64(end), u32(1));
  const p = put('m/net.pt', cat(z.subarray(0, end), rec, loc, z.subarray(end)));
  assert.match((await data('identify', { target: p })).type, /^pt/);
  assert.deepEqual((await data('unpack', { target: p })).map((e: any) => e.path), ['net/data.pkl', 'net/version']);
  assert.match((await data('model', { target: p })).format, /PyTorch/);
});

test('ONNX, Core ML, TensorFlow, Caffe, CNTK, SentencePiece: told apart by their structure', async () => {
  const val = (n: string) => cat(F(1, n), F(2, F(1, cat(F(1, 1), F(2, cat(F(1, F(1, 1)), F(1, F(1, 4)))))))), node = cat(F(1, 'x'), F(1, 'w'), F(2, 'y'), F(3, 'n0'), F(4, 'MatMul')), w = cat(F(1, 4), F(1, 2), F(2, 1), F(8, 'w'), F(9, Buffer.alloc(32)));
  const L: [string, string, Buffer, RegExp][] = [
    ['a.onnx', 'onnx', cat(F(1, 9), F(2, 'demo'), F(7, cat(F(1, node), F(2, 'g'), F(5, w), F(11, val('x')), F(12, val('y')))), F(8, cat(F(1, ''), F(2, 17)))), /MatMul/],
    ['a.mlmodel', 'coreml', cat(F(1, 4), F(2, cat(F(1, cat(F(1, 'in'), F(3, F(5, cat(F(1, 3), F(2, 65568)))))), F(10, cat(F(1, 'out'))))), F(500, F(1, cat(F(1, 'ip1'), F(2, 'in'), F(3, 'out'), F(140, cat(F(1, 3), F(2, 2))))))), /innerProduct/],
    ['a.pb', 'tfmodel', cat(F(1, cat(F(1, 'x'), F(2, 'Placeholder'))), F(1, cat(F(1, 'y'), F(2, 'PyFunc'), F(3, 'x')))), /PyFunc/],
    ['a.caffemodel', 'caffe', cat(F(1, 'net'), F(100, cat(F(1, 'conv1'), F(2, 'Convolution'), F(3, 'data'), F(4, 'conv1')))), /Convolution/],
    ['a.model', 'cntk', cat(F(1, 1), F(2, cat(F(1, 'type'), F(2, cat(F(1, 1), F(2, 6), F(8, 'CompositeFunction'))))), F(2, cat(F(1, 'uid'), F(2, cat(F(1, 1), F(2, 6), F(8, 'Composite1')))))), /CNTK model \(version 2\)/],
    ['sp.model', 'sentencepiece', cat(F(1, cat(F(1, '<unk>'), f32(2, 0), F(3, 2))), F(1, cat(F(1, 'hello'), f32(2, -1.5)))), /SentencePiece/],
  ];
  for (const [name, type, b, want] of L) {
    const p = put('m/' + name, b); assert.match((await data('identify', { target: p })).type, new RegExp(`^${type} `), name);
    assert.match(JSON.stringify(await data('model', { target: p })), want, name);
  }
  assert.match((await call('model', { target: put('m/a.pb', L[2][2]) })).limits!.join(), /risk: .*PyFunc/);
});

test('Models in text form: ncnn, Darknet, prototxt, LightGBM, XGBoost, OpenVINO, PMML, TF.js, Keras, MXNet', async () => {
  const L: [string, string, string, number][] = [
    ['a.param', 'ncnn', '7767517\n2 2\nInput data 0 1 data 0=3\nConvolution conv1 1 1 data conv1 0=8 1=3\n', 2],
    ['nomagic.param', 'ncnn', '2 2\nInput data 0 1 data 0=3\nConvolution conv1 1 1 data conv1 0=8 1=3\n', 2],
    ['y.cfg', 'darknet', '[net]\nbatch=1\nwidth=416\nheight=416\nchannels=3\n\n[convolutional]\nfilters=16\nsize=3\nstride=1\npad=1\nactivation=leaky\n', 1],
    ['a.prototxt', 'caffetext', "name: 'n'\nlayer {\n  name: \"data\"\n  type: \"Python\"\n  top: \"data\"\n  python_param { module: 'm' layer: 'L' }\n}\n", 1],
    ['lgb.txt', 'lightgbm', 'tree\nversion=v4\nnum_class=1\nnum_tree_per_iteration=1\nmax_feature_idx=1\nobjective=binary sigmoid:1\nfeature_names=f0 f1\n\nTree=0\nnum_leaves=2\nsplit_feature=0\nthreshold=0.5\nleaf_value=0.1 -0.1\n\nend of trees\n', 1],
    ['xgb.json', 'xgboost', '{"learner":{"attributes":{},"feature_names":["f0"],"feature_types":["float"],"gradient_booster":{"model":{"trees":[{"tree_param":{"num_nodes":"1"},"base_weights":[0.5],"left_children":[-1],"right_children":[-1],"split_indices":[0],"split_conditions":[0.5]}]},"name":"gbtree"},"learner_model_param":{"num_class":"0"},"objective":{"name":"binary:logistic"}},"version":[2,1,0]}', 1],
    ['m.xml', 'openvino', '<?xml version="1.0"?>\n<net name="n" version="11">\n<layers><layer id="0" name="x" type="Parameter" version="opset1"><output><port id="0"><dim>1</dim></port></output></layer></layers><edges></edges></net>', 1],
    ['m.pmml', 'pmml', '<?xml version="1.0"?>\n<PMML version="4.4"><DataDictionary><DataField name="x" optype="continuous" dataType="double"/></DataDictionary><TreeModel modelName="t" functionName="regression"></TreeModel></PMML>', 1],
    ['model.json', 'tfjs', '{"format":"graph-model","modelTopology":{"node":[{"name":"x","op":"Placeholder"}]},"weightsManifest":[{"paths":["g.bin"],"weights":[{"name":"w","shape":[2,2],"dtype":"float32"}]}]}', 1],
    ['k.json', 'kerasjson', '{"class_name":"Sequential","config":{"name":"s","layers":[{"class_name":"Dense","config":{"name":"d","units":4,"activation":"relu"}}]},"keras_version":"2.4.0"}', 1],
    ['s.json', 'mxnetsym', '{"nodes":[{"op":"null","name":"data","inputs":[]},{"op":"Activation","name":"relu","attrs":{"act_type":"relu"},"inputs":[[0,0,0]]}],"arg_nodes":[0],"heads":[[1,0,0]]}', 2],
  ];
  for (const [name, type, s, layers] of L) {
    const p = put('mt/' + name, s); assert.match((await data('identify', { target: p })).type, new RegExp(`^${type} `), name);
    const l = await data('model', { target: p, view: 'layers' }); assert.ok(Array.isArray(l) && l.length >= layers, `${name}: ${JSON.stringify(l)}`);
  }
  assert.match((await call('model', { target: put('mt/a.prototxt', L[3][2]) })).limits!.join(), /runs Python code/);
});

test('CNTK version 1: names, inputs and sizes come from the relations; ML.NET: component, columns, assembly', async () => {
  const w = (s: string) => Buffer.from(s + '\0', 'utf16le'), mat = cat(w('BMAT'), u64(4), w('unnamed'), u32(0), u64(3), u64(2), Buffer.alloc(24), w('EMAT'));
  const b = cat(w('BCN'), w('BVersion'), u64(18), w('EVersion'), u64(3), w('BNodeList'), w('float'), w('LearnableParameter'), w('W'), u32(0), mat, w('float'), w('InputValue'), w('features'), w('float'), w('Times'), w('z'), w('ENodeList'), w('BRelation'), w('W'), u64(0), w('features'), u64(0), w('z'), u64(2), w('W'), w('features'), w('ERelation'), w('BRootNodes'), w('ECN'));
  const p = put('m/v1.dnn', b); assert.match((await data('identify', { target: p })).type, /^cntk /);
  const l = await data('model', { target: p, view: 'layers' }); assert.deepEqual(l.map((x: any) => [x.name, x.type, x.inputs]), [['W', 'LearnableParameter', ''], ['features', 'InputValue', ''], ['z', 'Times', 'W, features']]);
  assert.equal((await data('model', { target: p, view: 'tensors' }))[0].dims, '3×2');
  const key = Buffer.alloc(0x130); key.write('ML\0MODEL', 0, 'latin1'); key.writeBigUInt64LE(0x110n, 0x20); key.writeBigUInt64LE(8n, 0x28); key.writeBigUInt64LE(0x118n, 0x30); key.write('XF CHAIN', 0x40, 'latin1'); key.write('TransformerChain', 0x50, 'latin1'); key.writeBigUInt64LE(0xc0n, 0x90); key.writeUInt32LE(40, 0x98); Buffer.from('Microsoft.ML, Vers.1', 'utf16le').copy(key, 0xc0); key.writeBigUInt64LE(10n, 0x110); Buffer.from('Label', 'utf16le').copy(key, 0x118);
  const m = put('m/ml.zip', zip({ 'TrainingInfo\\Version.txt': '1.5.0', 'TransformerChain\\Model.key': key })); assert.match((await data('identify', { target: m })).type, /^mlnet /);
  const ml = await data('model', { target: m }); assert.equal(ml.mlnet, '1.5.0'); assert.deepEqual(ml.types, { TransformerChain: 1 }); assert.deepEqual(ml.assemblies, ['Microsoft.ML, Vers.1']);
  assert.match((await data('model', { target: m, view: 'layers' }))[0].details, /columns Label/);
});

test('A model inside an application or an archive is found, read by name, and counted', async () => {
  const p = put('m/app.zip', zip({ 'readme.txt': 'hello', 'assets/net.param': '7767517\n1 1\nInput data 0 1 data 0=3\n', 'assets/y.cfg': '[net]\nwidth=4\n\n[convolutional]\nfilters=1\nsize=1\n' }));
  const d = await data('model', { target: p }); assert.deepEqual(d.models.map((m: any) => m.model), ['assets/net.param', 'assets/y.cfg']);
  assert.equal((await data('model', { target: p, name: 'y.cfg' })).model, 'assets/y.cfg');
  await assert.rejects(data('model', { target: p, name: 'nothing' }), /Model not found: nothing\. Present: assets/);
  await assert.rejects(data('model', { target: put('m/t.txt', 'just text') }), /is not a model of a known format and holds none/);
});

test('TFRecord recognized by its own checksum; a damaged length is refused', async () => {
  const { crc32c } = await import('../src/archive/crc.ts'), m = (b: Buffer) => { const c = crc32c(b); return u32((((c >>> 15) | (c << 17)) + 0xa282ead8) >>> 0); };
  const rec = (d: Buffer) => { const n = u64(d.length); return cat(n, m(n), d, m(d)); };
  const ev = cat(Buffer.from([9]), Buffer.alloc(8), F(3, 'brain.Event:2')), p = put('m/events.out', rec(ev));
  assert.match((await data('identify', { target: p })).type, /^tfrecord — TensorBoard events/);
  assert.equal((await data('decode', { target: p })).records, 1);
  const bad = rec(ev); bad[0] ^= 1; assert.doesNotMatch((await data('identify', { target: put('m/bad.out', bad) })).type, /^tfrecord/);
});

test('Python hidden in a Keras Lambda layer: the bytecode is dated and decompiled, the risk is said', async () => {
  const S = (x: string) => cat([0xda, x.length], x), B = (b: Uint8Array) => cat([0x73], u32(b.length), b), T = (...l: Buffer[]) => cat([0x29, l.length], ...l), E = T();
  // Python 3.8: def scale(a): return a * a
  const code = cat([0x63], u32(1), u32(0), u32(0), u32(1), u32(2), u32(0x43), B(Buffer.from([124, 0, 124, 0, 20, 0, 83, 0])), T(Buffer.from([0x4e])), E, T(S('a')), E, E, S('t.py'), S('scale'), u32(1), B(Buffer.alloc(0)));
  const cfg = { class_name: 'Sequential', config: { name: 's', layers: [{ class_name: 'Lambda', config: { name: 'lam', function: [code.toString('base64') + '\n', null, null], function_type: 'lambda' } }] }, keras_version: '2.4.0' };
  const p = put('m/lambda.json', JSON.stringify(cfg)), o = await call('model', { target: p });
  assert.match(o.limits!.join(), /Lambda layer “lam” carries Python bytecode that runs/);
  assert.match(await text('model', { target: p, view: 'code' }), /def scale\(a\):\s+return a \* a/);
});
