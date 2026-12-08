// Hardening from the CodeQL analysis: exclusive file creation, indicator labels from the real host,
// regular expressions without exponential backtracking, exact regular expression literals.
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

test('writes: never an overwrite, exclusive creation (existing file or link planted in between refused)', () => {
  const d = join(home, 'f', 'wx'); mkdirSync(d, { recursive: true });
  const f = join(d, 'a.txt');
  writeNew(f, 'one');
  assert.throws(() => writeNew(f, 'two'), /already exists/);
  assert.equal(readFileSync(f, 'utf8'), 'one');
  assert.equal(writeIfAbsent(f, 'three'), false);
  assert.equal(writeIfAbsent(join(d, 'b.txt'), 'four'), true);
  // A symbolic link to an existing file is not followed (if the system allows creating the link)
  const target = join(d, 'target.txt'), link = join(d, 'link.txt');
  writeFileSync(target, 'intact');
  let linked = true;
  try { symlinkSync(target, link); } catch { linked = false; }
  if (linked) { assert.throws(() => writeNew(link, 'trap'), /already exists/); assert.equal(readFileSync(target, 'utf8'), 'intact'); }
});

test('iocs: labels from the real host and the path, not a substring placed anywhere in the address', () => {
  const text = 'a https://discord.com/api/webhooks/1/abc b https://evil-trap.example/x?u=api.telegram.org/bot1 c https://api.telegram.org/bot123:AAxyz/send d https://pastebin.com/raw/xyz f https://notpastebin.com.evil-trap.example/a';
  const r = extractIocs([{ text, where: 'test' }]), note = (u: string) => r.iocs.find((q) => q.value === u)?.note;
  assert.equal(note('https://discord.com/api/webhooks/1/abc'), 'Discord webhook');
  assert.equal(note('https://api.telegram.org/bot123:AAxyz/send'), 'Telegram bot');
  assert.equal(note('https://pastebin.com/raw/xyz'), 'paste site');
  assert.equal(note('https://evil-trap.example/x?u=api.telegram.org/bot1'), undefined);
  assert.equal(note('https://notpastebin.com.evil-trap.example/a'), undefined);
});

test('C declarations: string without a closing quote parsed in linear time (no more exponential backtracking)', () => {
  const t0 = performance.now();
  try { new TypeDb(ABI_LP64).parse(`char *s = "${'\\a'.repeat(20000)};`); } catch { /* invalid declaration: only the time matters */ }
  assert.ok(performance.now() - t0 < 2000, `${Math.round(performance.now() - t0)} ms`);
});

test('regular expression literals (Hermes) identical to RegExp.prototype.toString, escaping of names', () => {
  for (const [s, f] of [['a/b', 'g'], ['a\\/b', ''], ['[/]', 'i'], ['', ''], ['x\ny', ''], ['\\\\/', ''], ['^https?:\\/\\/[^/]+', 'i'], ['\\[/\\]', '']] as const) assert.equal(regexLiteral(s, f), new RegExp(s, f).toString(), s);
  assert.ok(new RegExp(`^${escapeRegExp('a.b$c(d)[e]+?\\')}$`).test('a.b$c(d)[e]+?\\'));
  assert.ok(!new RegExp(`^${escapeRegExp('a.b')}$`).test('axb'));
});
