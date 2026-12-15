// Regular expressions on hostile input: V8's linear-time fallback switched on by the entry points, the time budget of
// the expressions written by the analyzed content (JavaScript interpreter, PowerShell -replace, Sigma |re), and the
// scans that replace backtracking-prone expressions (same answers, linear time).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers.ts';
import { duration, linearFallback, regexFallback, timeboxed, TimeUp, untrustedRegexMs } from '../src/util/regexguard.ts';
import { Interp, InterpError } from '../src/web/interp.ts';
import { parseJs } from '../src/web/js.ts';
import { deobfuscate } from '../src/native/deobf.ts';
import { addField, compileRules, newFields, runRules, SIGMA_MAX_STOPS, type SigmaEvent } from '../src/formats/sigma.ts';
import { parenKind } from '../src/archive/apple.ts';
import { negate } from '../src/managed/structure.ts';
import { Abc } from '../src/managed/swf.ts';
import { readCapture } from '../src/formats/signal.ts';

/** Runs f with the regex_ms setting at `ms` milliseconds. */
function withBudget<T>(ms: number, f: () => T): T {
  const old = process.env.OPSIS_REGEX_MS;
  process.env.OPSIS_REGEX_MS = String(ms);
  try { return f(); } finally { if (old === undefined) delete process.env.OPSIS_REGEX_MS; else process.env.OPSIS_REGEX_MS = old; }
}
/** Milliseconds f takes. */
const took = (f: () => unknown): number => { const t = performance.now(); f(); return performance.now() - t; };
/** The classic catastrophic input of /(a+)+$/: every split of the run of "a" is tried before failing on "!". */
const EVIL = 'a'.repeat(40) + '!';

test('regular expressions: the entry points switch on V8’s linear-time fallback before any expression runs', () => {
  const env = pathToFileURL(join(ROOT, 'src', 'util', 'env.ts')).href;
  const code = `await import(${JSON.stringify(env)}); const t = performance.now(); const r = /(a+)+$/.test(${JSON.stringify(EVIL)}); console.log(r, Math.round(performance.now() - t));`;
  const p = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', timeout: 60_000 });
  assert.equal(p.error, undefined, 'the match ran for a minute: no fallback');
  const [r, ms] = p.stdout.trim().split(' ');
  assert.equal(r, 'false');
  assert.ok(Number(ms) < 5000, `${ms} ms`);
});

test('regular expressions: what the fallback takes over; a time budget stops the others, nested budgets each apply', () => {
  assert.equal(regexFallback(), true);
  assert.equal(linearFallback(/(a+)+$/), true);
  assert.equal(linearFallback(/(?<=a)(b+)+$/gms), true);
  assert.equal(linearFallback(/(a+)+$/i), false);
  assert.equal(linearFallback(/(a+)+$/u), false);
  assert.equal(linearFallback(/(?=a)b/), false);
  assert.equal(linearFallback(/(a)\1/), false);
  for (const re of [/(a+)+$/i, /(?=(a+)+$)/, /(b)?(a+)+\1$/]) {
    let err: unknown;
    const ms = took(() => { try { timeboxed(() => re.test(EVIL), 200); } catch (e) { err = e; } });
    assert.ok(err instanceof TimeUp && err.ms === 200, String(re));
    assert.ok(ms < 5000, `${re}: ${ms} ms`);
  }
  // Nested: the inner budget stops its own work and the outer work goes on; the outer budget stops the inner work too
  assert.equal(timeboxed(() => { try { timeboxed(() => /(a+)+$/i.test(EVIL), 100); return 'not stopped'; } catch (e) { return e instanceof TimeUp ? `inner stopped after ${duration(e.ms)}` : 'other'; } }, 20_000), 'inner stopped after 100 ms');
  assert.throws(() => timeboxed(() => { try { timeboxed(() => /(a+)+$/i.test(EVIL), 20_000); } catch { return 'caught inside'; } return 'not stopped'; }, 150), (e) => e instanceof TimeUp && e.ms === 150);
  // Ordinary work and its own errors pass through unchanged
  assert.equal(timeboxed(() => 'aBc'.replace(/b/gi, 'x'), 1000), 'axc');
  assert.throws(() => timeboxed(() => { throw new RangeError('own error'); }, 1000), RangeError);
  assert.equal(withBudget(1234, () => untrustedRegexMs()), 1234);
  assert.equal(withBudget(Number.NaN, () => untrustedRegexMs()), 5000);
  assert.equal(duration(1500), '1.5 s');
});

test('JavaScript interpreter: the program’s regular expressions work; one that backtracks without end is stopped and named', () => {
  const run = (src: string) => new Interp(1_000_000).run(parseJs(src));
  assert.equal(run("'a-b-c'.split(/-/).join('+')"), 'a+b+c');
  assert.equal(run("'aXbxc'.replace(/x/gi, '_')"), 'a_b_c');
  assert.equal(run("'abc'.replace(/b/, function (m) { return m.toUpperCase(); })"), 'aBc');
  assert.equal(run("'abcabc'.search('ca')"), 2);
  assert.equal(run("'x12y'.match('[0-9]+')[0]"), '12');
  assert.equal(run("/b(.)/.exec('abc')[1]"), 'c');
  assert.equal(run("new RegExp('^a', 'i').test('Abc')"), true);
  // Formerly refused by a pattern heuristic: accepted, the time budget answers for it
  assert.equal(run("/(\\w+\\s?)+$/.test('ab cd')"), true);
  withBudget(300, () => {
    const ms = took(() => assert.throws(() => run(`/(a+)+$/i.test('${EVIL}')`), (e) => e instanceof InterpError && /\/\(a\+\)\+\$\/i stopped after 300 ms/.test(e.message)));
    assert.ok(ms < 5000, `${ms} ms`);
    assert.throws(() => run(`'${EVIL}'.replace(/(?=(a+)+$)/g, '')`), /stopped after 300 ms/);
    assert.throws(() => run(`'${EVIL}'.match('(b)?(a+)+\\\\1$')`), /stopped after 300 ms/);
  });
});

test('PowerShell -replace: the script’s own pattern runs under the time budget; stopped, it is stated and left as written', () => {
  assert.match(deobfuscate("$u = ('hxxp://a.example/x' -replace 'xx','tt')", 'powershell').text, /'http:\/\/a\.example\/x'/);
  withBudget(300, () => {
    let r!: ReturnType<typeof deobfuscate>;
    const ms = took(() => { r = deobfuscate(`$v = ('${EVIL}' -replace '(a+)+$','x'); $w = ('abc' -replace 'b','X')`, 'powershell'); });
    assert.ok(ms < 10_000, `${ms} ms`);
    assert.ok(r.notes.some((n) => /-replace pattern stopped after 300 ms \(it backtracks without end\): \(a\+\)\+\$ left as written/.test(n)), r.notes.join('; '));
    assert.match(r.text, /-replace '\(a\+\)\+\$'/);
    assert.match(r.text, /'aXc'/);
    // A script full of them: each runs once; after five stops the following ones are left as written, and said
    const many = Array.from({ length: 8 }, (_, i) => `$v${i} = ('${EVIL}${i}' -replace '(a+)+$','x')`).join('\n');
    const ms2 = took(() => { r = deobfuscate(many, 'powershell'); });
    assert.ok(ms2 < 20_000, `${ms2} ms`);
    assert.ok(r.notes.some((n) => /after 5 -replace patterns stopped by time, the following ones are left as written/.test(n)), r.notes.join('; '));
  });
});

test('Sigma: a rule whose expression backtracks without end is stopped per event, counted, then switched off; the others are unaffected', () => {
  const ev = (cmd: string, i: number): SigmaEvent => { const f = newFields(); addField(f, 'CommandLine', cmd); return { fields: f, ref: `event ${i}` }; };
  const y = (title: string, det: string) => `title: ${title}\nlevel: high\nlogsource:\n    product: windows\ndetection:\n    sel:\n        ${det}\n    condition: sel\n`;
  const rules = compileRules([y('Stuck', "CommandLine|re: '(a+)+$'"), y('Plain', "CommandLine|contains: 'aaa'")].join('---\n'), 'guard.yml').rules;
  assert.deepEqual(rules.map((r) => r.unsupported), [undefined, undefined]);
  withBudget(200, () => {
    let r!: ReturnType<typeof runRules>;
    const ms = took(() => { r = runRules(rules, Array.from({ length: 6 }, (_, i) => ev(EVIL, i)), { kind: 'windows' }); });
    assert.ok(ms < 15_000, `${ms} ms`);
    assert.equal(r.hits.find((h) => h.rule.title === 'Plain')?.count, 6);
    assert.equal(r.hits.find((h) => h.rule.title === 'Stuck'), undefined);
    assert.deepEqual(r.stopped.map((s) => [s.rule.title, s.stops, s.unevaluated, s.first]), [['Stuck', SIGMA_MAX_STOPS, 6 - SIGMA_MAX_STOPS, 'event 0']]);
    assert.equal(r.budgetMs, 200);
  });
  // Without a stuck rule, nothing is stopped and every event is evaluated
  const r = runRules(rules.slice(1), Array.from({ length: 40_000 }, (_, i) => ev(i % 2 ? 'xaaay' : 'b', i)), { kind: 'windows' });
  assert.equal(r.hits[0].count, 20_000);
  assert.deepEqual(r.stopped, []);
});

test('scans replacing backtracking-prone expressions: same answers, linear time on hostile input', () => {
  // Disk image partition kind: “(...)” ending the name, before “:…”
  assert.equal(parenKind('disk image (Apple_HFS : 3)'), 'Apple_HFS');
  assert.equal(parenKind('x (a) (b)  '), 'b');
  assert.equal(parenKind('x (a))'), '');
  assert.equal(parenKind('(:x)'), '');
  assert.equal(parenKind('no kind'), '');
  let ms = took(() => assert.equal(parenKind('(' + ' '.repeat(300_000) + '(x)'), 'x'));
  assert.ok(ms < 1000, `partition kind: ${ms} ms`);
  // Negated comparison: the last operator with text on both sides, a single line
  assert.equal(negate('a == b'), 'a != b');
  assert.equal(negate('x < y'), 'x >= y');
  assert.equal(negate('i >= n'), 'i < n');
  ms = took(() => negate('a == a\n' + ' == a'.repeat(60_000)));
  assert.ok(ms < 1000, `negation: ${ms} ms`);
  // SWF constructor: its parameters stay, only the return type is left out (formerly cut at the first “:” of the last word)
  const fake = { mn: (t: number) => ['void', 'int', 'String'][t], value: () => '' };
  const m = { params: [1, 2], opts: [], names: ['a', 'b'], flags: 0, ret: 0 };
  assert.equal((Abc.prototype.sig as any).call(fake, m, 'Foo', false), 'function Foo(a:int, b:String)');
  assert.equal((Abc.prototype.sig as any).call(fake, m, 'foo'), 'function foo(a:int, b:String):void');
  // 0/1 signal columns: 91 bytes took 4 seconds with the former expression (overlapping blank runs, degree 8)
  ms = took(() => readCapture(Buffer.from(('0' + '\n'.repeat(12)).repeat(7) + '!')));
  assert.ok(ms < 1000, `0/1 columns: ${ms} ms`);
});
