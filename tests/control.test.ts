// Schema, registry, settings, reset, expectation checks, evidence, permissions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { call, data, home, put, reg, session, text } from './helpers.ts';
import { validate, t, InputError, closest } from '../src/core/schema.ts';
import { pick } from '../src/tools/def-control.ts';

test('schema: conversions, bounds, suggestions', () => {
  const s = { a: t.req('x'), n: t.int('n', { min: 1, max: 10, def: 3 }), b: t.bool('b'), l: t.strs('l'), e: t.oneOf(['one', 'two'] as const, 'e') };
  assert.deepEqual(validate(s, { a: 5, n: '0x4', b: 'yes', l: 'x, y' }), { a: '5', n: 4, b: true, l: ['x', 'y'] });
  assert.equal(validate(s, { a: 'z', n: 99 }).n, 10);
  assert.throws(() => validate(s, {}), /required/);
  assert.throws(() => validate(s, { a: 'x', e: 'twa' }), /two/);
  assert.throws(() => validate(s, { a: 'x', bb: 1 }), InputError);
  assert.equal(closest('decompil', ['decompile', 'diff']), 'decompile');
});
test('registry: unique names, descriptions, valid schemas', () => {
  const l = reg.list();
  assert.ok(l.length >= 110, `${l.length} tools`);
  for (const x of l) {
    assert.match(x.name, /^[a-z][a-z0-9_]*$/);
    assert.ok(x.desc.length > 20 && x.title.length >= 2, x.name);
    const sc = reg.schema(x);
    assert.equal(sc.type, 'object');
    for (const [k, p] of Object.entries<any>(sc.properties)) { assert.ok(p.description !== undefined || p.type, `${x.name}.${k}`); if (p.enum && p.default !== undefined) assert.ok(p.enum.includes(p.default), `${x.name}.${k}`); }
  }
  assert.throws(() => reg.get('decompil'), /decompile/);
});
test('path in a result', () => {
  const v = { a: [{ b: 1 }, { b: 2 }], s: 'abc' };
  assert.equal(pick(v, 'a[1].b'), 2);
  assert.deepEqual(pick(v, 'a[*].b'), [1, 2]);
  assert.equal(pick(v, 'a.length'), 2);
  assert.equal(pick(v, 'z.y'), undefined);
});
test('persistent settings', async () => {
  const set = await data('settings', { action: 'set', key: 'max_tokens', value: '4000' });
  assert.equal(set.value, 4000);
  assert.equal(process.env.OPSIS_MAX_TOKENS, '4000');
  assert.equal((await data('settings')).find((x: any) => x.key === 'max_tokens').origin, 'saved setting');
  await assert.rejects(call('settings', { action: 'set', key: 'workers', value: '9999' }), /between 1 and 64/);
  await assert.rejects(call('settings', { action: 'set', key: 'worker', value: '2' }), /workers/);
  await data('settings', { action: 'reset' });
  assert.equal(process.env.OPSIS_MAX_TOKENS, undefined);
});
test('expectation checks and evidence', async () => {
  const p = put('v.json', JSON.stringify({ a: 1, list: [1, 2, 3] }));
  const r = await data('check', { target: p, checks: [{ tool: 'decode', field: 'a', value: 1 }, { tool: 'decode', field: 'list', op: 'contains', value: 2 }, { tool: 'decode', field: 'list.length', op: '>=', value: 4 }, { tool: 'decode', field: 'absent', op: 'missing' }, { tool: 'extract_firmware', args: { out: 'x' }, field: 'a' }, { tool: 'nexistepas', field: 'a' }] });
  assert.deepEqual([r.met, r.not_met, r.errors], [3, 1, 2]);
  assert.equal(r.verdict, 'expectations not met');
});
test('evidence: stable identifier, export, import, comparison, forgetting', async () => {
  const p = put('e.json', '{"x":1}'), q = await reg.call('decode', { target: p }, session), q2 = await reg.call('decode', { target: p }, session);
  assert.match(q.evidence!, /^ev_[0-9a-f]{20}$/);
  assert.equal(q.evidence, q2.evidence);
  const id = (await data('unknown', { target: p, add: 'what is x for?' }));
  assert.ok(id);
  const f1 = join(home, 'l1.json'), f2 = join(home, 'l2.json');
  await data('evidence_export', { target: p, path: f1 });
  await data('identify', { target: p });
  await data('evidence_export', { target: p, path: f2 });
  await assert.rejects(call('evidence_export', { target: p, path: f2 }), /already exists/);
  const c = await data('evidence_compare', { first: f1, second: f2 });
  assert.equal(c.same_target, 'yes');
  assert.ok(c.evidence.identical >= 1 && c.evidence.added >= 1, JSON.stringify(c.evidence));
  const dry = await data('forget', { target: p, what: 'evidence' });
  assert.ok(dry[0].lines >= 1 && dry[0].state === 'would be erased');
  await data('forget', { target: p, what: 'evidence', confirm: true });
  assert.equal((await data('forget', { target: p, what: 'evidence' }))[0].lines, 0);
  const imp = await data('evidence_import', { target: p, path: f1 });
  assert.ok(imp.evidence >= 1);
  const other = put('other.json', '{"y":2}');
  await assert.rejects(call('evidence_import', { target: other, path: f1 }), /another target/);
  // An export written by Revelix 2.x (French keys and question states) is still read
  const v2 = join(home, 'v2.json');
  writeFileSync(v2, JSON.stringify({ cible: { sha256: createHash('sha256').update('{"x":1}').digest('hex') }, preuves: [{ outil: 'decode', args: { v: 2 }, resultat: 'x', resume: 'from 2.x' }], notes: [{ genre: 'comment', adresse: 0, cle: '', valeur: 'old note' }], unknowns: [{ question: 'legacy?', status: 'résolue', resolution: 'yes' }] }));
  const imp2 = await data('evidence_import', { target: p, path: v2 });
  assert.deepEqual([imp2.annotations, imp2.evidence, imp2.questions], [1, 1, 1]);
  const qs = await data('unknown', { target: p });
  assert.ok(qs.some((q: any) => q.question === 'legacy?' && q.state === 'resolved' && q.response === 'yes'), JSON.stringify(qs));
});
test('permissions: execution, network and device refused by default', async () => {
  for (const [tool, args] of [['process', { action: 'run', target: put('p.exe', 'MZ') }], ['external_run', { tool: 'upx', target: put('z.bin', 'x') }]] as const) await assert.rejects(call(tool, args), /security policy/, tool);
});
test('allowed folders', async () => {
  writeFileSync(join(home, 'outside.txt'), 'x');
  session.policy.roots = [join(home, 'f')];
  try { await assert.rejects(call('open', { path: join(home, 'outside.txt') }), /outside the allowed folders/); } finally { session.policy.roots = []; }
});
test('missing file, folder, empty target', async () => {
  await assert.rejects(call('open', { path: join(home, 'nothing.bin') }), /not found/);
  await assert.rejects(call('open', { path: home }), /folder/);
  assert.equal((await data('identify', { target: put('empty.bin', '') })).type.startsWith('empty'), true);
});

test('tools: by group or by words; nothing found and an unknown group are said', async () => {
  assert.match(await text('tools', {}), /^## Session and targets[^]*\n## Firmware \(firmware\)\n- firmware — /); assert.match(await text('tools', { query: 'Firmware' }), /^## Firmware/);
  const l = await text('tools', { query: 'protobuf' }); assert.match(l, /^- protobuf_schemas — /); assert.doesNotMatch(l, /^- tools /m);
  assert.match(await text('tools', { query: 'zzzz' }), /^No tool for “zzzz”\. Groups: session/); await assert.rejects(text('tools', { group: 'nope' }), /Unknown group “nope”/);
});
