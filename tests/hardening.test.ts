// Hardening from the CodeQL analysis: exclusive file creation, indicator labels from the real host,
// regular expressions without exponential backtracking, exact regular expression literals.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, X509Certificate } from 'node:crypto';
import { call, data, home, selfSigned, session } from './helpers.ts';
import { writeAfter, writeFree, writeNew, writeIfAbsent } from '../src/util/write.ts';
import { readCapped, readHead } from '../src/util/files.ts';
import { render } from '../src/core/render.ts';
import { jsText } from '../src/native/deobf.ts';
import { escapeRegExp } from '../src/util/bin.ts';
import { extractIocs } from '../src/native/iocs.ts';
import { TypeDb, ABI_LP64 } from '../src/native/ctypes.ts';
import { regexLiteral } from '../src/managed/hermes.ts';
import { run } from '../src/external/process.ts';
import { withoutGenerics } from '../src/rust/decompile.ts';
import { certInfo } from '../src/formats/asn1.ts';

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

test('files: measured and read from one opening; a taken name gives another one, or is refused before the work starts', async () => {
  const d = join(home, 'f', 'once'); mkdirSync(join(d, 'folder.txt'), { recursive: true });
  assert.equal(writeFree(join(d, 'a.tar.gz'), '1'), join(d, 'a.tar.gz')); assert.equal(writeFree(join(d, 'a.tar.gz'), '22'), join(d, 'a.tar~2.gz')); assert.equal(writeFree(join(d, 'a.tar.gz'), '333'), join(d, 'a.tar~3.gz'));
  assert.equal(writeFree(join(d, 'folder.txt'), 'x'), join(d, 'folder~2.txt'), 'the name of a folder is taken too'); assert.equal(readFileSync(join(d, 'a.tar.gz'), 'utf8'), '1');
  assert.equal(readCapped(join(d, 'a.tar~3.gz'), 2), null); assert.equal(String(readCapped(join(d, 'a.tar~3.gz'), 3)), '333'); const sizes: number[] = []; assert.equal(readCapped(join(d, 'a.tar~2.gz'), (n) => sizes.push(n) > 1), null); assert.deepEqual(sizes, [2]);
  const h = readHead(join(d, 'a.tar~3.gz'), 2); assert.deepEqual([String(h.data), h.size], ['33', 3]);
  let ran = 0; const work = (text: string) => async () => { ran++; return { text, result: ran }; };
  assert.equal(await writeAfter(join(d, 'r.json'), work('{}')), 1); assert.equal(readFileSync(join(d, 'r.json'), 'utf8'), '{}');
  await assert.rejects(writeAfter(join(d, 'r.json'), work('no')), /already exists/); assert.equal(ran, 1, 'refused before the work');
  await assert.rejects(writeAfter(join(d, 's.json'), async () => { throw new Error('failed work'); }), /failed work/); assert.equal(existsSync(join(d, 's.json')), false, 'no empty file is left');
  // The session: a missing file, a folder, a file over the limit
  const s = session; assert.throws(() => s.readFile(join(d, 'none.bin')), /File not found/); assert.throws(() => s.readFile(d), /is a folder/); assert.throws(() => s.readFile(join(d, 'a.tar.gz', 'x')), /File not found/);
  process.env.OPSIS_MAX_FILE = '2'; try { assert.throws(() => s.readFile(join(d, 'a.tar~3.gz')), /too large \(3 bytes, limit 2\)/); } finally { delete process.env.OPSIS_MAX_FILE; }
  const l = await data('identify', { path: d }); assert.ok(l.some((x: any) => x.file === 'r.json' && x.size === 2), JSON.stringify(l)); assert.ok((await call('identify', { path: d, limit: 2 })).limits!.some((x: string) => /stopped at 2 files/.test(x)));
});

test('tables: a pipe inside a value stays inside its cell, whatever stands before it', () => {
  const t = render([{ a: 'x|y', b: 1 }, { a: String.raw`C:\dir\|z`, b: 2 }]).split('\n'); assert.deepEqual(t, ['a | b', String.raw`x\|y | 1`, String.raw`C:\dir\\\|z | 2`]);
  const cells = (l: string) => [...l.matchAll(/((?:\\.|[^|\\])*)(?:\||$)/g)].map((m) => m[1].trim()).filter(Boolean); assert.deepEqual(t.map((l) => cells(l).length), [2, 2, 2]);
});

test('JavaScript strings: escapes read in one pass', () => {
  const r = String.raw;
  assert.equal(jsText(r`\x41\u0042\u{43}\104 \'\" \n\t\q`), 'ABCD \'" \n\tq'); assert.equal(jsText(r`\\x41 \\\x41`), r`\x41 \A`); assert.equal(jsText(r`\u{1F600}\0\08\x4 \u12`), '\u{1F600}\0\x008\\x4 \\u12'); assert.equal(jsText('a\\\r\nb\\\nc'), 'abc');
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

test('Rust paths: generic arguments left out at any depth, arrows are not brackets, an unclosed one changes nothing', () => {
  for (const [a, b] of [['core::ops::FnOnce<fn(A) -> B>::call', 'core::ops::FnOnce::call'], ['<alloc::vec::Vec<T> as core::fmt::Debug>::fmt', '::fmt'], ['a<b<c<d<e<f>>>>>::g<h>', 'a::g'], ['a<b::c', 'a<b::c'], ['x -> y', 'x -> y']]) assert.equal(withoutGenerics(a), b);
});

test('certificates: fingerprints of the certificate itself, whatever follows it in the file', () => {
  const x = new X509Certificate(selfSigned().cert), i = certInfo(x.raw), h = (a: string) => createHash(a).update(x.raw).digest('hex');
  assert.deepEqual([i.sha1, i.sha256], [h('sha1'), h('sha256')]);
});

test('.cmd scripts: arguments arrive as given; a character that cmd.exe would interpret is refused, in the path too', { skip: process.platform !== 'win32' && 'Windows only' }, async () => {
  const d = join(home, '100%x'), s = join(home, 'say.cmd'); mkdirSync(d, { recursive: true });
  for (const p of [s, join(d, 'say.cmd')]) writeFileSync(p, '@echo off\r\necho [%~1] [%~2]\r\n');
  assert.equal((await run(s, ['a b', 'c(d)'])).out, '[a b] [c(d)]\r\n');
  await assert.rejects(async () => run(s, ['%PATH%']), /Argument refused/); await assert.rejects(async () => run(join(d, 'say.cmd'), []), /Path refused/);
});
