// Durcissements issus de l'analyse CodeQL : création exclusive des fichiers, étiquettes d'indicateurs d'après l'hôte réel,
// expressions régulières sans retour arrière exponentiel, littéraux d'expression régulière exacts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { home } from './helpers.ts';
import { writeNew, writeIfAbsent } from '../src/util/write.ts';
import { escapeRegExp } from '../src/util/bin.ts';
import { extractIocs } from '../src/native/iocs.ts';
import { TypeDb, ABI_LP64 } from '../src/native/ctypes.ts';
import { regexLiteral } from '../src/managed/hermes.ts';

test('écritures : jamais d’écrasement, création exclusive (fichier existant ou lien posé entre-temps refusés)', () => {
  const d = join(home, 'f', 'wx'); mkdirSync(d, { recursive: true });
  const f = join(d, 'a.txt');
  writeNew(f, 'un');
  assert.throws(() => writeNew(f, 'deux'), /existe déjà/);
  assert.equal(readFileSync(f, 'utf8'), 'un');
  assert.equal(writeIfAbsent(f, 'trois'), false);
  assert.equal(writeIfAbsent(join(d, 'b.txt'), 'quatre'), true);
  // Un lien symbolique vers un fichier existant n'est pas suivi (si le système permet de créer le lien)
  const target = join(d, 'cible.txt'), link = join(d, 'lien.txt');
  writeFileSync(target, 'intact');
  let linked = true;
  try { symlinkSync(target, link); } catch { linked = false; }
  if (linked) { assert.throws(() => writeNew(link, 'piège'), /existe déjà/); assert.equal(readFileSync(target, 'utf8'), 'intact'); }
});

test('iocs : étiquettes d’après l’hôte réel et le chemin, pas une sous-chaîne placée n’importe où dans l’adresse', () => {
  const text = 'a https://discord.com/api/webhooks/1/abc b https://evil-trap.example/x?u=api.telegram.org/bot1 c https://api.telegram.org/bot123:AAxyz/send d https://pastebin.com/raw/xyz f https://notpastebin.com.evil-trap.example/a';
  const r = extractIocs([{ text, where: 'essai' }]), note = (u: string) => r.iocs.find((q) => q.value === u)?.note;
  assert.equal(note('https://discord.com/api/webhooks/1/abc'), 'webhook Discord');
  assert.equal(note('https://api.telegram.org/bot123:AAxyz/send'), 'robot Telegram');
  assert.equal(note('https://pastebin.com/raw/xyz'), 'site de collage');
  assert.equal(note('https://evil-trap.example/x?u=api.telegram.org/bot1'), undefined);
  assert.equal(note('https://notpastebin.com.evil-trap.example/a'), undefined);
});

test('déclarations C : chaîne sans guillemet fermant analysée en temps linéaire (plus de retour arrière exponentiel)', () => {
  const t0 = performance.now();
  try { new TypeDb(ABI_LP64).parse(`char *s = "${'\\a'.repeat(20000)};`); } catch { /* déclaration invalide : seul le temps compte */ }
  assert.ok(performance.now() - t0 < 2000, `${Math.round(performance.now() - t0)} ms`);
});

test('littéraux d’expression régulière (Hermes) identiques à RegExp.prototype.toString, échappement des noms', () => {
  for (const [s, f] of [['a/b', 'g'], ['a\\/b', ''], ['[/]', 'i'], ['', ''], ['x\ny', ''], ['\\\\/', ''], ['^https?:\\/\\/[^/]+', 'i'], ['\\[/\\]', '']] as const) assert.equal(regexLiteral(s, f), new RegExp(s, f).toString(), s);
  assert.ok(new RegExp(`^${escapeRegExp('a.b$c(d)[e]+?\\')}$`).test('a.b$c(d)[e]+?\\'));
  assert.ok(!new RegExp(`^${escapeRegExp('a.b')}$`).test('axb'));
});
