// Interface web : pour chaque type de fichier reconnu, les onglets et l'arbre appellent des outils et des vues qui existent.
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

test('plus de 300 types reconnus, tous dotés d’onglets valides', () => {
  assert.ok(types.size > 300, `${types.size}`);
  const bad: string[] = [];
  for (const [type, category] of types) {
    const v = viewsFor({ ident: { type, category, desc: '' }, isNative: false, data: Buffer.alloc(0), name: 'x' } as any), calls = [...(v.tabs ?? []).map((t: any) => [t.tool, t.args]), ...(v.tree ? [[v.tree.tool, v.tree.args], [v.tree.tool, { ...v.tree.open, [v.tree.param]: v.tree.list ? ['x'] : 'x' }]] : [])];
    if (!calls.length && !v.native) bad.push(`${type} : aucun onglet`);
    for (const [tool, args] of calls) { const t = reg.tools.get(tool); if (!t) { bad.push(`${type} → ${tool}`); continue; } try { validate(t.input, args ?? {}); } catch (e: any) { bad.push(`${type} → ${tool} ${JSON.stringify(args)} : ${e.message}`); } }
  }
  assert.deepEqual(bad, []);
});
test('aucun type ne provoque d’erreur interne à l’ouverture ni au décodage', async () => {
  const { structured } = await import('../src/formats/decode.ts');
  for (const type of types.keys()) for (const b of [Buffer.alloc(0), Buffer.alloc(64), Buffer.alloc(4096, 0xff), Buffer.from(Array.from({ length: 2048 }, (_, i) => (i * 37) & 255))]) {
    for (const [n, f] of [['ouverture', () => openArchive(b, type, 'x')], ['décodage', () => structured(b, type, 'x')]] as const) { const t0 = performance.now(); try { f(); } catch (e: any) { assert.ok(!(e instanceof TypeError) && !(e instanceof ReferenceError) && !(e instanceof RangeError), `${n} ${type} : ${e.stack}`); } assert.ok(performance.now() - t0 < 3000, `${n} ${type} trop lent`); }
  }
});
test('ouverture depuis l’interface : cible imbriquée dans une archive', async () => {
  const f = put('imb.zip', zip({ 'dossier/a.json': '{"k":1}' }));
  await data('unpack', { target: f, action: 'open', path: 'dossier/a.json' });
  assert.match(session.current!.path, /imb\.zip!dossier\/a\.json$/);
  assert.deepEqual(await data('decode'), { k: 1 });
});
