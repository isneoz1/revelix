// Schéma, registre, réglages, remise à zéro, vérification d'attentes, preuves, droits.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { call, data, home, put, reg, session } from './helpers.ts';
import { validate, t, InputError, closest } from '../src/core/schema.ts';
import { pick } from '../src/tools/def-control.ts';

test('schéma : conversions, bornes, propositions', () => {
  const s = { a: t.req('x'), n: t.int('n', { min: 1, max: 10, def: 3 }), b: t.bool('b'), l: t.strs('l'), e: t.oneOf(['un', 'deux'] as const, 'e') };
  assert.deepEqual(validate(s, { a: 5, n: '0x4', b: 'oui', l: 'x, y' }), { a: '5', n: 4, b: true, l: ['x', 'y'] });
  assert.equal(validate(s, { a: 'z', n: 99 }).n, 10);
  assert.throws(() => validate(s, {}), /obligatoire/);
  assert.throws(() => validate(s, { a: 'x', e: 'dux' }), /deux/);
  assert.throws(() => validate(s, { a: 'x', bb: 1 }), InputError);
  assert.equal(closest('decompil', ['decompile', 'diff']), 'decompile');
});
test('registre : noms uniques, descriptions, schémas valides', () => {
  const l = reg.list();
  assert.ok(l.length >= 110, `${l.length} outils`);
  for (const x of l) {
    assert.match(x.name, /^[a-z][a-z0-9_]*$/);
    assert.ok(x.desc.length > 20 && x.title.length >= 2, x.name);
    const sc = reg.schema(x);
    assert.equal(sc.type, 'object');
    for (const [k, p] of Object.entries<any>(sc.properties)) { assert.ok(p.description !== undefined || p.type, `${x.name}.${k}`); if (p.enum && p.default !== undefined) assert.ok(p.enum.includes(p.default), `${x.name}.${k}`); }
  }
  assert.throws(() => reg.get('decompil'), /decompile/);
});
test('chemin dans un résultat', () => {
  const v = { a: [{ b: 1 }, { b: 2 }], s: 'abc' };
  assert.equal(pick(v, 'a[1].b'), 2);
  assert.deepEqual(pick(v, 'a[*].b'), [1, 2]);
  assert.equal(pick(v, 'a.length'), 2);
  assert.equal(pick(v, 'z.y'), undefined);
});
test('réglages durables', async () => {
  const set = await data('settings', { action: 'set', key: 'max_tokens', value: '4000' });
  assert.equal(set.valeur, 4000);
  assert.equal(process.env.REVELIX_MAX_TOKENS, '4000');
  assert.equal((await data('settings')).find((x: any) => x.cle === 'max_tokens').origine, 'réglage enregistré');
  await assert.rejects(call('settings', { action: 'set', key: 'workers', value: '9999' }), /entre 1 et 64/);
  await assert.rejects(call('settings', { action: 'set', key: 'worker', value: '2' }), /workers/);
  await data('settings', { action: 'reset' });
  assert.equal(process.env.REVELIX_MAX_TOKENS, undefined);
});
test('vérification d’attentes et preuves', async () => {
  const p = put('v.json', JSON.stringify({ a: 1, liste: [1, 2, 3] }));
  const r = await data('check', { target: p, checks: [{ outil: 'decode', champ: 'a', valeur: 1 }, { outil: 'decode', champ: 'liste', op: 'contient', valeur: 2 }, { outil: 'decode', champ: 'liste.length', op: '>=', valeur: 4 }, { outil: 'decode', champ: 'absent', op: 'manque' }, { outil: 'extract_firmware', args: { out: 'x' }, champ: 'a' }, { outil: 'nexistepas', champ: 'a' }] });
  assert.deepEqual([r.conformes, r.ecarts, r.erreurs], [3, 1, 2]);
  assert.equal(r.verdict, 'non conforme');
});
test('preuves : identifiant stable, export, import, comparaison, oubli', async () => {
  const p = put('e.json', '{"x":1}'), q = await reg.call('decode', { target: p }, session), q2 = await reg.call('decode', { target: p }, session);
  assert.match(q.evidence!, /^ev_[0-9a-f]{20}$/);
  assert.equal(q.evidence, q2.evidence);
  const id = (await data('unknown', { target: p, add: 'à quoi sert x ?' }));
  assert.ok(id);
  const f1 = join(home, 'l1.json'), f2 = join(home, 'l2.json');
  await data('evidence_export', { target: p, path: f1 });
  await data('identify', { target: p });
  await data('evidence_export', { target: p, path: f2 });
  await assert.rejects(call('evidence_export', { target: p, path: f2 }), /existe déjà/);
  const c = await data('evidence_compare', { first: f1, second: f2 });
  assert.equal(c.meme_cible, 'oui');
  assert.ok(c.preuves.identiques >= 1 && c.preuves.ajoutees >= 1, JSON.stringify(c.preuves));
  const dry = await data('forget', { target: p, what: 'evidence' });
  assert.ok(dry[0].lignes >= 1 && dry[0].etat === 'seraient effacées');
  await data('forget', { target: p, what: 'evidence', confirm: true });
  assert.equal((await data('forget', { target: p, what: 'evidence' }))[0].lignes, 0);
  const imp = await data('evidence_import', { target: p, path: f1 });
  assert.ok(imp.preuves >= 1);
  const other = put('autre.json', '{"y":2}');
  await assert.rejects(call('evidence_import', { target: other, path: f1 }), /autre cible/);
});
test('droits : exécution, réseau et appareil refusés par défaut', async () => {
  for (const [tool, args] of [['process', { action: 'run', target: put('p.exe', 'MZ') }], ['external_run', { tool: 'upx', target: put('z.bin', 'x') }]] as const) await assert.rejects(call(tool, args), /politique de sécurité/, tool);
});
test('dossiers autorisés', async () => {
  writeFileSync(join(home, 'hors.txt'), 'x');
  session.policy.roots = [join(home, 'f')];
  try { await assert.rejects(call('open', { path: join(home, 'hors.txt') }), /hors des dossiers autorisés/); } finally { session.policy.roots = []; }
});
test('fichier absent, dossier, cible vide', async () => {
  await assert.rejects(call('open', { path: join(home, 'rien.bin') }), /introuvable/);
  await assert.rejects(call('open', { path: home }), /dossier/);
  assert.equal((await data('identify', { target: put('vide.bin', '') })).type.startsWith('empty'), true);
});
