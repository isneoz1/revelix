// Web interface: for every recognized file type, the tabs and the tree call tools and views that exist.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, data, put, reg, session, zip } from './helpers.ts';
import { viewsFor } from '../src/ui/api.ts';
import { validate } from '../src/core/schema.ts';
import { openArchive } from '../src/archive/archive.ts';

const src = readFileSync(join(ROOT, 'src', 'formats', 'identify.ts'), 'utf8'), types = new Map<string, string>();
for (const m of src.matchAll(/\[\d+, '(?:hex:)?[^']*', '([a-z0-9]+)', '([a-z]+)', '/g)) types.set(m[1], m[2]);
for (const m of src.matchAll(/type: '([a-z0-9]+)', category: '([a-z]+)'/g)) types.set(m[1], m[2]);
for (const m of src.matchAll(/T\('([a-z0-9]+)', '[^']*'(?:, '([a-z]+)')?\)/g)) types.set(m[1], m[2] ?? 'script');

test('more than 300 recognized types, all with valid tabs', () => {
  assert.ok(types.size > 300, `${types.size}`);
  const bad: string[] = [];
  for (const [type, category] of types) {
    const v = viewsFor({ ident: { type, category, desc: '' }, isNative: false, data: Buffer.alloc(0), name: 'x' } as any), calls = [...(v.tabs ?? []).map((t: any) => [t.tool, t.args]), ...(v.tree ? [[v.tree.tool, v.tree.args], [v.tree.tool, { ...v.tree.open, [v.tree.param]: v.tree.list ? ['x'] : 'x' }]] : [])];
    if (!calls.length && !v.native) bad.push(`${type}: no tab`);
    for (const [tool, args] of calls) { const t = reg.tools.get(tool); if (!t) { bad.push(`${type} → ${tool}`); continue; } try { validate(t.input, args ?? {}); } catch (e: any) { bad.push(`${type} → ${tool} ${JSON.stringify(args)}: ${e.message}`); } }
  }
  assert.deepEqual(bad, []);
});
test('no type causes an internal error on opening or decoding', async () => {
  const { structured } = await import('../src/formats/decode.ts');
  for (const type of types.keys()) for (const b of [Buffer.alloc(0), Buffer.alloc(64), Buffer.alloc(4096, 0xff), Buffer.from(Array.from({ length: 2048 }, (_, i) => (i * 37) & 255))]) {
    for (const [n, f] of [['aperture', () => openArchive(b, type, 'x')], ['decoding', () => structured(b, type, 'x')]] as const) { const t0 = performance.now(); try { f(); } catch (e: any) { assert.ok(!(e instanceof TypeError) && !(e instanceof ReferenceError) && !(e instanceof RangeError), `${n} ${type}: ${e.stack}`); } assert.ok(performance.now() - t0 < 3000, `${n} ${type} too slow`); }
  }
});
test('opening from the interface: target nested in an archive', async () => {
  const f = put('nested.zip', zip({ 'folder/a.json': '{"k":1}' }));
  await data('unpack', { target: f, action: 'open', path: 'folder/a.json' });
  assert.match(session.current!.path, /nested\.zip!folder\/a\.json$/);
  assert.deepEqual(await data('decode'), { k: 1 });
});
