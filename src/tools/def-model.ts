// AI models: one tool for every common framework, read without running anything.
import { basename } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { openArchive } from '../archive/archive.ts';
import { identify } from '../formats/identify.ts';
import { MODEL_TYPES, readModel, type FileOf, type ModelRead } from '../formats/models.ts';
import { pickles, pickleSource } from '../formats/pickle.ts';
import { cutText, plural } from '../util/cut.ts';

const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 200_000 }) };
const page = (l: any[], a: any) => ({ data: l.slice(a.offset ?? 0, (a.offset ?? 0) + (a.limit ?? 100)), limits: l.length > (a.offset ?? 0) + (a.limit ?? 100) ? [`${plural(l.length, 'item')} in all (offset/limit)`] : [] });
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const wrapErr = <T>(f: () => T): T => { try { return f(); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(e.message); } };

/** Extensions under which models travel inside an archive or an application. */
const MODEL_EXT = /\.(tflite|lite|onnx|ort|pb|pbtxt|pt|pth|pt2|ptl|ckpt|gguf|ggml|safetensors|mlmodel|h5|hdf5|keras|caffemodel|prototxt|params?|rknn|mnn|nb|pte|pkl|pickle|joblib|npz|cbm|ubj|model|pdmodel|pdiparams|msgpack|t7|cfg|dnn|cmf|spm|bin|json|xml|txt)$/i;
const ZIPPED = new Set(['pt', 'keras', 'mlpackage', 'mlnet', 'dl4j', 'npz']);

interface Found { name: string; type: string; desc: string; size: number; read: () => Buffer }
/** Content of a ZIP-based model. */
function filesOf(b: Buffer, type: string, name: string): FileOf[] { const a = openArchive(b, ZIPPED.has(type) ? 'zip' : type, name); if (!a) throw new InputError(`“${name}”: unreadable container`); return a.entries; }
/** Models stored inside an archive, an application or a disk image: found by their content, not only by their name. */
function inside(x: Target, limits: string[]): Found[] {
  let a: ReturnType<typeof openArchive> = null;
  try { a = openArchive(x.data, x.ident.type, x.name); } catch { return []; }
  if (!a) return [];
  const out: Found[] = []; let big = 0, bad = 0;
  for (const e of a.entries) {
    if (!e.size || e.size < 12 || (!MODEL_EXT.test(e.path) && /\.\w{1,12}$/.test(basename(e.path)))) continue;
    if (e.size > 2 ** 31 - 1) { big++; continue; }
    let d: Buffer; try { d = e.read(); } catch { bad++; continue; }
    const k = identify(d, basename(e.path));
    if (MODEL_TYPES[k.type] && k.type !== 'tfrecord') out.push({ name: e.path, type: k.type, desc: k.desc, size: e.size, read: () => d });
  }
  if (big) limits.push(`${plural(big, 'file')} over 2 GiB not examined`);
  if (bad) limits.push(`${plural(bad, 'file')} of the archive could not be read`);
  return out;
}

export const modelTools: Tool[] = [{
  name: 'model', group: 'format', title: 'AI models',
  desc: 'AI models of every common framework, read without running them: PyTorch (.pt, TorchScript, exported program), pickle (scikit-learn, joblib), Keras, TensorFlow, TF Lite, TF.js, ONNX, ONNX Runtime, GGUF, GGML, safetensors, Core ML, XGBoost, LightGBM, CatBoost, PaddlePaddle, Caffe, Caffe2, MXNet, CNTK, ML.NET, Deeplearning4j, ncnn, MNN, RKNN, ExecuTorch, OpenVINO, PMML, Torch7, Darknet, Flax, SentencePiece: architecture, layers, tensors, embedded code, and what loading the file would run. Finds the models stored in an application or an archive.',
  input: { target: TARGET, view: t.oneOf(['overview', 'layers', 'tensors', 'code', 'source', 'models'] as const, 'view (models: those inside an archive; source: a pickle rewritten as Python)', { def: 'overview' }), name: t.str('model inside an archive or an application (view=models lists them)'), filter: t.str('regex'), ...PAGE },
  run: (a, c) => {
    const x = c.target(), limits: string[] = [], f = rx(a.filter);
    let b = x.data, ty = x.ident.type, name = x.name;
    const direct = !!MODEL_TYPES[ty] || ty === 'gzip' || ty === 'zlib';
    const list = () => x.slot('models', () => { const l: string[] = [], m = inside(x, l); return { m, l }; });
    if (a.view === 'models' || a.name || !direct) {
      const { m, l } = list(); limits.push(...l);
      if (a.view === 'models') return m.length ? { ...page(m.filter((q) => !f || f.test(q.name)).map((q) => ({ model: q.name, format: q.desc, size: q.size })), a), next: ['model name=<model>'] } : { data: `No model inside “${x.name}” (${x.ident.desc}).`, limits };
      const hit = a.name ? m.find((q) => q.name === a.name) ?? m.find((q) => q.name.toLowerCase().includes(a.name!.toLowerCase())) : m.length === 1 ? m[0] : null;
      if (!hit) {
        if (a.name) throw new InputError(`Model not found: ${a.name}${m.length ? `. Present: ${cutText(m.map((q) => q.name).join(', '), 600)}` : ` (no model inside “${x.name}”)`}`);
        if (m.length) return { data: { container: x.ident.desc, models: m.slice(0, 200).map((q) => ({ model: q.name, format: q.desc, size: q.size })) }, limits: m.length > 200 ? [...limits, `${plural(m.length, 'model')}, 200 shown: model view=models`] : limits, next: ['model name=<model>'] };
        throw new InputError(`“${x.name}” (${x.ident.desc}) is not a model of a known format and holds none${limits.length ? ` (${limits.join('; ')})` : ''}. Formats read: ${[...new Set(Object.values(MODEL_TYPES))].join(', ')}.`);
      }
      b = hit.read(); ty = hit.type; name = hit.name;
    }
    const r: ModelRead = x.slot(`model:${name}`, () => wrapErr(() => readModel(b, ty, () => filesOf(b, ty, name))));
    if (r.risks?.length) limits.push(...r.risks.map((q) => `risk: ${q}`));
    if (r.notes?.length) limits.push(...r.notes);
    const at = name === x.name ? '' : ` name=${JSON.stringify(name)}`, next = [...(r.layers?.length ? [`model${at} view=layers`] : []), ...(r.tensors?.length ? [`model${at} view=tensors`] : []), ...(r.code?.length ? [`model${at} view=code`] : []), ...(/^(pickle|pt)$/.test(ty) ? [`model${at} view=source`] : [])];
    const paged = (l: any[], hit: (q: any) => boolean, what: string) => { if (!l.length) return { data: `No ${what} described in this file (${r.info.format ?? MODEL_TYPES[ty]}).`, limits, next }; const p = page(l.filter(hit), a); return { data: p.data, limits: [...p.limits, ...limits] }; };
    switch (a.view) {
      case 'layers': return paged(r.layers ?? [], (q) => !f || f.test(q.name) || f.test(q.type), 'layer');
      case 'tensors': return paged(r.tensors ?? [], (q) => !f || f.test(q.name) || f.test(q.type), 'tensor');
      case 'code': return r.code?.length ? { text: r.code.filter((q) => !f || f.test(q.name) || f.test(q.text)).map((q) => `# ${q.name}\n${q.text}`).join('\n\n'), limits } : { data: 'No program code stored in this file.', limits };
      case 'source': {
        const raw = ty === 'gzip' ? gunzipSync(b) : b, one = (d: Buffer, n: string) => { const p = wrapErr(() => pickles(d)); if (p.error) limits.push(`${n}: ${p.error}`); return p.list.map((q, i) => `# ${n}${p.list.length > 1 ? `, pickle ${i + 1} of ${p.list.length}` : ''}\n${pickleSource(q)}`).join('\n\n'); };
        if (ty === 'pt') { const files = filesOf(b, ty, name).filter((q) => /\.pkl$/.test(q.path) && q.size && (!f || f.test(q.path))); if (files.length) return { text: files.map((q) => one(q.read(), q.path)).join('\n\n'), limits }; }
        if (!/^(pickle|gzip|zlib)$/.test(ty)) throw new InputError(`view=source rewrites a pickle as Python; this file is ${MODEL_TYPES[ty] ?? ty}. Use view=layers, tensors or code.`);
        return { text: one(raw, basename(name)), limits };
      }
    }
    return { data: { ...(name === x.name ? {} : { model: name }), ...r.info }, limits, next };
  },
}];
