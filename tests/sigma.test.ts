// Sigma engine (3.0): wildcards and escapes, modifiers (including windash as in pySigma), keywords, conditions,
// Windows sources (Sysmon, Security 4688 and its aliases), pySigma pipelines, diagnostics (missing sources and fields,
// logs of unknown origin), and all the log readers: Windows XML and JSON, Sysmon for Linux, syslog,
// Cisco, auditd, Kubernetes, CloudTrail (and OCSF), Google Cloud (native, Filebeat, Splunk export), Workspace, Azure,
// Okta, Microsoft 365, GitHub, Bitbucket, OpenCanary, Zeek (JSON and TSV), IIS, W3C proxy, Apache, Squid, FortiGate,
// key=value, text; gzip, UTF-16, binary refused, unreadable parts counted. Data built from the
// public specifications and formats; no real data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { put, call } from './helpers.ts';
import { compileRules, compilePipelines, runRules, sigmaRunner, newFields, addField, type SigmaEvent, type LogKind, type Pipeline } from '../src/formats/sigma.ts';
import { sigmaEvents } from '../src/formats/sigmalogs.ts';

// ---------- Test helpers ----------
const ev = (o: Record<string, string | string[]>, text?: string): SigmaEvent => {
  const f = newFields();
  for (const [k, v] of Object.entries(o)) for (const x of [v].flat()) addField(f, k, x);
  return { fields: f, ref: 'test', ...(text !== undefined ? { text: [text] } : {}) };
};
/** Sigma rule: detection (indented by 4) and source (product windows by default). */
const rule = (det: string, ls = '    product: windows', title = 'Test') => `title: ${title}\nid: 0b3c4a1e-0000-4000-8000-000000000001\nlevel: high\ntags:\n    - attack.execution\n    - attack.t1059.001\nlogsource:\n${ls}\ndetection:\n${det}\n`;
function compile(y: string, pipes: Pipeline[] = []) {
  const r = compileRules(y, 'test.yml', pipes);
  assert.deepEqual(r.skipped, []);
  return r.rules;
}
/** Number of events of the first rule; the rule must be understood and applicable. */
function count(y: string, events: Iterable<SigmaEvent>, log: LogKind = { kind: 'windows' }, pipes: Pipeline[] = []): number {
  const rules = compile(y, pipes);
  assert.equal(rules[0].unsupported, undefined);
  const r = runRules(rules, events, log);
  assert.deepEqual(r.notApplicable.map((x) => x.reason), []);
  return r.hits[0]?.count ?? 0;
}
const unsupported = (y: string, pipes: Pipeline[] = []) => compile(y, pipes)[0].unsupported ?? '';
/** Rule run over a log (text or bytes) read by sigmaEvents. */
function onLog(y: string, input: string | Buffer) {
  const lg = sigmaEvents(Buffer.isBuffer(input) ? input : Buffer.from(input)), rules = compile(y), r = runRules(rules, lg.events, lg.log, 10);
  return { lg, r, n: r.hits[0]?.count ?? 0, why: r.notApplicable[0]?.reason, unsup: rules[0].unsupported };
}

// ---------- Wildcards, escapes, case ----------
test('Sigma: “*” and “?” wildcards, “\\*” “\\?” “\\\\” escapes, case ignored except with “cased”', () => {
  const sel = (v: string, mods = '') => rule(String.raw`    sel:
        CommandLine${mods}: '${v}'
    condition: sel`);
  const cl = (s: string) => ev({ CommandLine: s });
  // “\*” is a literal asterisk (regression: it used to become a regular expression quantifier)
  assert.equal(count(sel(String.raw`schtasks /delete /tn \* /f`), [cl('schtasks /delete /tn * /f'), cl('schtasks /delete /tn x /f'), cl('schtasks /delete /tn  /f')]), 1);
  assert.equal(count(sel(String.raw`\*`), [cl('*'), cl('x')]), 1);
  assert.equal(count(sel(String.raw`a\?`), [cl('a?'), cl('ab'), cl('a')]), 1);
  assert.equal(count(sel('a?c'), [cl('abc'), cl('ac'), cl('abbc')]), 1);
  assert.equal(count(sel('*whoami*'), [cl('cmd /c WHOAMI /all'), cl('cmd /c id')]), 1);
  assert.equal(count(sel('cmd*all'), [cl('cmd /c whoami /all'), cl('xcmd /all'), cl('cmd /c whoami /allx')]), 1);
  // “\\”: literal backslash, followed here by a wildcard
  assert.equal(count(sel(String.raw`C:\\*`), [cl(String.raw`C:\Windows`), cl('C:/Windows')]), 1);
  // backslash before an ordinary character: literal; before “*”: it escapes it (literal asterisk)
  assert.equal(count(sel(String.raw`C:\Windows\System32\\*`), [cl(String.raw`C:\Windows\System32\cmd.exe`), cl(String.raw`C:\Windows\cmd.exe`)]), 1);
  assert.equal(count(sel(String.raw`C:\Windows\System32\*`), [cl(String.raw`C:\Windows\System32\cmd.exe`), cl(String.raw`C:\Windows\System32*`)]), 1);
  assert.equal(count(sel('WHOAMI', '|cased'), [cl('whoami'), cl('WHOAMI')]), 1);
  // long line: no backtracking blow-up (edge wildcards removed, segments searched without backtracking)
  const t0 = Date.now();
  assert.equal(count(sel('*a*b*c*d*e*f*g*'), [cl('x'.repeat(200_000))]), 0);
  assert.equal(count(sel('*a*b*c*'), [cl('ab'.repeat(100_000) + 'c')]), 1);
  assert.ok(Date.now() - t0 < 5000);
});

test('Sigma: wildcards — random differential test against a reference expression (4 modes, case)', () => {
  let s = 12345; const rnd = (n: number) => { s = (s * 1103515245 + 12345) & 0x7fffffff; return s % n; };
  const pick = (alpha: string, n: number) => Array.from({ length: n }, () => alpha[rnd(alpha.length)]).join('');
  const rules: string[] = [], ref: RegExp[] = [], mods = ['', '|contains', '|startswith', '|endswith'];
  for (let k = 0; k < 400; k++) {
    const pat = pick('ab*A?', 1 + rnd(6)), mod = mods[rnd(4)];
    rules.push(`title: R${k}\nlogsource:\n    product: windows\ndetection:\n    sel:\n        F${mod}: '${pat}'\n    condition: sel\n`);
    const body = pat.replace(/\*/g, '[\\s\\S]*').replace(/\?/g, '[\\s\\S]');
    ref.push(new RegExp(`${mod === '' || mod === '|startswith' ? '^' : ''}${body}${mod === '' || mod === '|endswith' ? '$' : ''}`, 'i'));
  }
  const compiled = compileRules(rules.join('---\n'), 'random.yml').rules;
  assert.equal(compiled.length, 400);
  for (let k = 0; k < 3000; k++) {
    const subject = pick('abAB', rnd(9)), e = ev({ F: subject });
    for (let j = 0; j < compiled.length; j++) assert.equal(compiled[j].match!(e), ref[j].test(subject), `“${rules[j].match(/F[^:]*: '(.*)'/)![0]}” on “${subject}”`);
  }
});

// ---------- Modifiers ----------
test('Sigma: contains, startswith, endswith, all, cased, exists, null, fieldref, numbers', () => {
  const one = (det: string, events: SigmaEvent[]) => count(rule(det), events);
  assert.equal(one(`    sel:\n        Image|endswith: '.exe'\n        CommandLine|startswith: 'cmd'\n    condition: sel`, [ev({ Image: 'a.EXE', CommandLine: 'CMD /c' }), ev({ Image: 'a.dll', CommandLine: 'cmd' })]), 1);
  assert.equal(one(`    sel:\n        CommandLine|contains|all:\n            - 'net'\n            - 'user'\n    condition: sel`, [ev({ CommandLine: 'net user x' }), ev({ CommandLine: 'net group' })]), 1);
  assert.equal(one(`    sel:\n        CommandLine|contains:\n            - 'a1'\n            - 'b2'\n    condition: sel`, [ev({ CommandLine: 'x b2 y' }), ev({ CommandLine: 'c3' })]), 1);
  assert.equal(one(`    sel:\n        Hashes|exists: true\n    condition: sel`, [ev({ Hashes: 'x' }), ev({ Other: 'y' })]), 1);
  assert.equal(one(`    sel:\n        Hashes|exists: false\n    condition: sel`, [ev({ Hashes: 'x' }), ev({ Other: 'y' })]), 1);
  assert.equal(one(`    sel:\n        Description: null\n    condition: sel`, [ev({ Description: '' }), ev({ Other: 'y' }), ev({ Description: 'z' })]), 2);
  assert.equal(one(`    sel:\n        SourceUser|fieldref: TargetUser\n    condition: sel`, [ev({ SourceUser: 'Bob', TargetUser: 'bob' }), ev({ SourceUser: 'a', TargetUser: 'b' })]), 1);
  assert.equal(one(`    sel:\n        Size|gt: 100\n    condition: sel`, [ev({ Size: '101' }), ev({ Size: '100' }), ev({ Size: 'x' })]), 1);
  assert.equal(one(`    sel:\n        Size|gte: 100\n    condition: sel`, [ev({ Size: '100' }), ev({ Size: '99' })]), 1);
  assert.equal(one(`    sel:\n        Size|lt: 10\n    condition: sel`, [ev({ Size: '9.5' }), ev({ Size: '10' })]), 1);
  assert.equal(one(`    sel:\n        Size|lte: 10\n    condition: sel`, [ev({ Size: '10' }), ev({ Size: '11' })]), 1);
  // several values of one field (JSON arrays, Zeek sets): one match is enough
  assert.equal(one(`    sel:\n        Answers: '5.6.7.8'\n    condition: sel`, [ev({ Answers: ['1.2.3.4', '5.6.7.8'] })]), 1);
});

test('Sigma: base64, base64offset (three offsets), utf16le and wide, re (flags), IPv4 and IPv6 cidr', () => {
  const one = (det: string, events: SigmaEvent[]) => count(rule(det), events);
  const b64 = (s: string | Buffer) => Buffer.from(s).toString('base64');
  assert.equal(one(`    sel:\n        Data|base64: 'abc'\n    condition: sel`, [ev({ Data: 'YWJj' }), ev({ Data: 'YWJjZA==' })]), 1);
  // base64offset: the string is found whatever its offset in the encoded data
  const off = `    sel:\n        CommandLine|base64offset|contains: 'http://'\n    condition: sel`;
  for (const pre of ['', 'a', 'ab', 'abc']) assert.equal(one(off, [ev({ CommandLine: `powershell -e ${b64(`${pre}http://evil/x`)}` })]), 1, `offset ${pre.length}`);
  assert.equal(one(off, [ev({ CommandLine: b64('https://x') })]), 0);
  for (const how of ['utf16le', 'wide']) {
    const det = `    sel:\n        CommandLine|${how}|base64offset|contains: 'Invoke-'\n    condition: sel`;
    for (const pre of ['', 'I', 'IE', 'IEX ']) assert.equal(one(det, [ev({ CommandLine: b64(Buffer.from(`${pre}Invoke-Expression`, 'utf16le')) })]), 1, `${how} ${pre}`);
  }
  assert.equal(one(`    sel:\n        CommandLine|re: '^cmd\\.exe /c (whoami|id)$'\n    condition: sel`, [ev({ CommandLine: 'cmd.exe /c id' }), ev({ CommandLine: 'CMD.EXE /c id' })]), 1);
  assert.equal(one(`    sel:\n        CommandLine|re|i: '^cmd\\.exe'\n    condition: sel`, [ev({ CommandLine: 'CMD.EXE /c id' })]), 1);
  assert.equal(one(`    sel:\n        CommandLine|re: '(?i)^cmd\\.exe'\n    condition: sel`, [ev({ CommandLine: 'CMD.EXE /c id' })]), 1);
  assert.equal(one(`    sel:\n        CommandLine|re|s: 'a.b'\n    condition: sel`, [ev({ CommandLine: 'a\nb' })]), 1);
  assert.equal(one(`    sel:\n        CommandLine|re|m: '^b$'\n    condition: sel`, [ev({ CommandLine: 'a\nb' })]), 1);
  assert.match(unsupported(rule(`    sel:\n        CommandLine|re: '(?x)a b'\n    condition: sel`)), /flag.*x/);
  assert.match(unsupported(rule(`    sel:\n        CommandLine|re: '(unclosed'\n    condition: sel`)), /regular expression/);
  assert.equal(one(`    sel:\n        DestinationIp|cidr:\n            - '10.0.0.0/8'\n            - 'fe80::/10'\n    condition: sel`, [ev({ DestinationIp: '10.1.2.3' }), ev({ DestinationIp: '11.0.0.1' }), ev({ DestinationIp: 'fe80::1' }), ev({ DestinationIp: '2001:db8::1' })]), 2);
  assert.match(unsupported(rule(`    sel:\n        DestinationIp|cidr: '10.0.0.0/33'\n    condition: sel`)), /invalid/);
});

test('Sigma: windash as in pySigma (“-” or “/” at the start of a word, five variants, each position on its own)', () => {
  const det = (v: string, more = '') => rule(`    sel:\n        CommandLine|contains|windash${more}: '${v}'\n    condition: sel`);
  const cl = (s: string) => ev({ CommandLine: s });
  assert.equal(count(det(' -enc '), [cl('x -enc y'), cl('x /enc y'), cl('x \u2013enc y'), cl('x \u2014enc y'), cl('x \u2015enc y'), cl('x enc y')]), 5);
  // “/” is also a windash position: ' /accepteula' finds ' -accepteula'
  assert.equal(count(det(' /accepteula'), [cl('procdump.exe -accepteula -ma lsass.exe'), cl('procdump.exe /accepteula')]), 2);
  // independent positions (Cartesian product of pySigma)
  assert.equal(count(det(' -a -b'), [cl('x -a /b'), cl('x /a -b'), cl('x \u2013a \u2014b'), cl('x -a b')]), 3);
  // dash that is not at the start of a word: literal
  assert.equal(count(det('a-b'), [cl('xa-b'), cl('xa/b')]), 1);
  // windash with encoding: variants expanded, then encoded
  const b64 = (s: string) => Buffer.from(s).toString('base64');
  assert.equal(count(rule(`    sel:\n        CommandLine|windash|base64offset|contains: ' -nop'\n    condition: sel`), [cl(b64('powershell /nop')), cl(b64('powershell -nop')), cl(b64('powershell nop'))]), 2);
});

test('Sigma: keywords (lists, “|all”, “|re” without a field), raw text or field values', () => {
  const kw = rule(`    keywords:\n        - 'mimikatz'\n        - 'sekurlsa::'\n    condition: keywords`);
  assert.equal(count(kw, [ev({}, 'run Sekurlsa::LogonPasswords'), ev({ CommandLine: 'MIMIKATZ.exe' }), ev({ CommandLine: 'calc' })]), 2);
  const all = rule(`    kw:\n        '|all':\n            - 'net'\n            - 'user'\n    condition: kw`);
  assert.equal(count(all, [ev({}, 'net user admin'), ev({ A: 'net', B: 'user' }), ev({}, 'net group')]), 2);
  const re = rule(`    kw:\n        '|re': 'evil\\d+'\n    condition: kw`);
  assert.equal(count(re, [ev({}, 'x evil42 y'), ev({}, 'evil')]), 1);
  assert.match(unsupported(rule(`    kw:\n        '|exists': true\n    condition: kw`)), /without a field name/);
});

test('Sigma: conditions (and, or, not, parentheses, 1 of, all of, them without “_”), refused forms stated', () => {
  const det = (cond: string) => rule(`    sel1:\n        A: '1'\n    sel2:\n        B: '2'\n    sel3:\n        C: '3'\n    _filter:\n        D: '4'\n    condition: ${cond}`);
  const E = [ev({ A: '1' }), ev({ A: '1', B: '2' }), ev({ A: '1', B: '2', C: '3' }), ev({ D: '4' }), ev({ A: '1', D: '4' })];
  assert.equal(count(det('sel1 and not sel2'), E), 2);
  assert.equal(count(det('sel1 and not (sel2 or _filter)'), E), 1);
  assert.equal(count(det('1 of sel*'), E), 4);
  assert.equal(count(det('all of sel*'), E), 1);
  assert.equal(count(det('1 of them'), E), 4);
  assert.equal(count(det('all of them'), E), 1);
  assert.equal(count(det('sel3 or _filter'), E), 3);
  assert.equal(count(rule(`    sel1:\n        A: '1'\n    sel2:\n        B: '2'\n    condition:\n        - sel2\n        - sel1 and not sel2`), E), 4);
  assert.match(unsupported(det('sel1 | count() > 5')), /aggregation/);
  assert.match(unsupported(det('sel1 and')), /incomplete/);
  assert.match(unsupported(det('sel9')), /missing/);
  assert.match(unsupported(det('1 of zz*')), /no selection/);
  assert.match(unsupported(rule(`    sel1:\n        A: '1'\n    timeframe: 5m\n    condition: sel1`)), /timeframe/);
  assert.match(unsupported(rule(`    sel1:\n        A|expand: '%x%'\n    condition: sel1`)), /expand/);
  assert.match(unsupported(rule(`    sel1:\n        A|whatever: 'x'\n    condition: sel1`)), /unknown/);
  assert.match(unsupported(rule(`    sel1: []\n    condition: sel1`)), /empty list/);
  // documents that are not simple rules: stated, never silently ignored
  const r = compileRules(`title: Corr\ncorrelation:\n    type: event_count\n---\naction: global\nlogsource:\n    product: windows\n---\n- a\n`, 'multi.yml');
  assert.equal(r.rules.length, 0);
  assert.deepEqual(r.skipped.map((s) => s.reason.split(' ')[0]), ['correlation', '“action:', 'document']);
  assert.match(compileRules('a: [', 'broken.yml').skipped[0].reason, /unreadable YAML/);
});

// ---------- Windows sources ----------
test('Sigma: Windows categories (Sysmon and Security 4688 with its names), services, non-applicable rules', () => {
  const SYSMON = 'Microsoft-Windows-Sysmon/Operational';
  const det = rule(String.raw`    sel:
        Image|endswith: '\cmd.exe'
        ParentImage|endswith: '\winword.exe'
    condition: sel`, '    product: windows\n    category: process_creation');
  const E = [
    ev({ Channel: SYSMON, EventID: '1', Image: String.raw`C:\Windows\System32\cmd.exe`, ParentImage: String.raw`C:\Office\WINWORD.EXE` }),
    ev({ Channel: 'Security', EventID: '4688', NewProcessName: String.raw`C:\Windows\System32\cmd.exe`, ParentProcessName: String.raw`C:\Office\winword.exe` }),
    ev({ Channel: SYSMON, EventID: '3', Image: String.raw`C:\Windows\System32\cmd.exe`, ParentImage: String.raw`C:\Office\winword.exe` }),
  ];
  assert.equal(count(det, E), 2);
  const svc = rule(`    sel:\n        EventID: 4624\n    condition: sel`, '    product: windows\n    service: security');
  assert.equal(count(svc, [ev({ Channel: 'Security', EventID: '4624' }), ev({ Channel: 'System', EventID: '4624' })]), 1);
  const rules = [...compile(rule(`    sel:\n        A: '1'\n    condition: sel`, '    product: linux')), ...compile(rule(`    sel:\n        A: '1'\n    condition: sel`, '    product: windows\n    category: antivirus')), ...compile(rule(`    sel:\n        A: '1'\n    condition: sel`, '    product: windows\n    service: nonexistent'))];
  const r = runRules(rules, [ev({ A: '1' })], { kind: 'windows' });
  assert.deepEqual(r.notApplicable.map((x) => x.reason), ['product “linux”', 'category “antivirus” without an equivalent in a Windows log', 'service “nonexistent” without an associated Windows channel']);
  assert.equal(r.hits.length, 0);
});

// ---------- pySigma pipelines ----------
const PIPE = `name: test
priority: 20
transformations:
    - id: names
      type: field_name_mapping
      mapping:
          CommandLine: process.command_line
          Image:
              - process.executable
              - process.name
      rule_conditions:
          - type: logsource
            category: process_creation
    - id: prefix
      type: field_name_prefix
      prefix: 'winlog.'
      field_name_conditions:
          - type: include_fields
            fields:
                - EventID
    - id: addition
      type: add_condition
      conditions:
          event.category: process
    - id: source
      type: change_logsource
      product: elastic
      rule_conditions:
          - type: logsource
            category: process_creation
postprocessing:
    - type: template
      template: x
`;
test('Sigma: pySigma pipelines (renaming, prefix, added condition, changed source, priorities, notes)', () => {
  const pipes = compilePipelines([{ text: PIPE, file: 'test.yml' }, { text: 'name: first\npriority: 5\ntransformations:\n    - type: set_state\n      key: a\n      val: b\n', file: 'p0.yml' }]);
  assert.deepEqual(pipes.map((p) => p.name), ['first', 'test']);
  assert.match(pipes[1].notes.join(' '), /postprocessing/);
  const y = rule(String.raw`    sel:
        CommandLine|contains: 'whoami'
        Image|endswith: '\whoami.exe'
        EventID: 1
    condition: sel`, '    product: windows\n    category: process_creation');
  const [r] = compile(y, pipes);
  assert.deepEqual(r.logsource, { product: 'elastic', category: 'process_creation' });
  assert.deepEqual([...r.fields].sort(), ['event.category', 'process.command_line', 'process.executable', 'process.name', 'winlog.EventID']);
  assert.deepEqual(r.piped, ['set_state', 'names', 'prefix', 'addition', 'source']);
  const E = [
    ev({ 'process.command_line': 'cmd /c whoami /all', 'process.name': String.raw`C:\Windows\System32\whoami.exe`, 'event.category': 'process', 'winlog.EventID': '1' }),
    ev({ 'process.command_line': 'cmd /c whoami /all', 'process.name': String.raw`C:\Windows\System32\whoami.exe`, 'event.category': 'network', 'winlog.EventID': '1' }),
    ev({ 'process.command_line': 'whoami', 'process.executable': String.raw`C:\x\whoami.exe`, 'event.category': 'process', 'winlog.EventID': '1' }),
    ev({ CommandLine: 'whoami', Image: String.raw`C:\x\whoami.exe`, EventID: '1' }),
  ];
  assert.equal(count(y, E, { kind: 'json' }, pipes), 2);
});

test('Sigma: pipelines — removal, refusal, rule conditions (list, expression), unknown transformation, errors', () => {
  const P = (t: string) => compilePipelines([{ text: `name: p\ntransformations:\n${t}`, file: 'p.yml' }]);
  const y = (tags = '') => `title: R\nlevel: low\ntags:\n    - attack.t1003${tags}\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    sel:\n        Hashes|contains: 'abc'\n        Image|endswith: 'x.exe'\n    condition: sel\n`;
  const drop = P(`    - type: drop_detection_item\n      field_name_conditions:\n          - type: include_fields\n            fields:\n                - Hashes\n`);
  assert.equal(count(y(), [ev({ Image: 'c:/x.exe' })], { kind: 'json' }, drop), 1);
  assert.match(unsupported(`title: R\nlogsource:\n    product: windows\ndetection:\n    sel:\n        Hashes: 'a'\n    condition: sel\n`, drop), /fully removed/);
  assert.match(unsupported(y(), P(`    - type: detection_item_failure\n      message: field Hashes missing from this engine\n      field_name_conditions:\n          - type: include_fields\n            fields:\n                - Hashes\n`)), /field Hashes missing/);
  const fail = P(`    - type: rule_failure\n      message: refused\n      rule_conditions:\n          - type: tag\n            tag: attack.t1059\n`);
  assert.equal(unsupported(y(), fail), '');
  assert.match(unsupported(y('\n    - attack.t1059'), fail), /refused/);
  const expr = P(`    - type: rule_failure\n      message: refused by expression\n      rule_conditions:\n          a:\n              type: logsource\n              product: windows\n          b:\n              type: tag\n              tag: attack.t1059\n      rule_cond_expr: a and not b\n`);
  assert.match(unsupported(y(), expr), /by expression/);
  assert.equal(unsupported(y('\n    - attack.t1059'), expr), '');
  const unknown = P(`    - type: value_placeholders\n      rule_conditions:\n          - type: tag\n            tag: attack.t1059\n`);
  assert.match(unsupported(y('\n    - attack.t1059'), unknown), /value_placeholders.*not supported/);
  assert.equal(unsupported(y(), unknown), '');
  assert.match(unsupported(y(), P(`    - type: add_condition\n      template: true\n      conditions:\n          a: b\n`)), /template/);
  assert.throws(() => compilePipelines([{ text: 'name: x\n', file: 'empty.yml' }]), /transformations/);
  assert.throws(() => compilePipelines([{ text: 'a: [', file: 'broken.yml' }]), /unreadable YAML/);
});

// ---------- Diagnostics ----------
test('Sigma: missing sources, missing fields, JSON of unknown origin (rules never evaluated are stated)', () => {
  const SYSMON = 'Microsoft-Windows-Sysmon/Operational';
  const rules = [
    ...compile(rule(`    sel:\n        OriginalFileName: 'x'\n    condition: sel`, '    product: windows\n    category: process_creation')),
    ...compile(rule(`    sel:\n        QueryName: 'x'\n    condition: sel`, '    product: windows\n    category: dns_query')),
  ];
  const r = runRules(rules, [ev({ Channel: SYSMON, EventID: '1', Image: 'a' })], { kind: 'windows' });
  assert.deepEqual(r.emptySources, [{ source: 'windows / dns_query', rules: 1 }]);
  assert.deepEqual(r.missingFields, { OriginalFileName: 1 });
  // JSON of unknown origin: a negation for another product must not flag everything
  const neg = compile(rule(`    sel:\n        'a.b': 'x'\n    condition: not sel`, '    product: other'));
  const j = runRules(neg, [ev({ c: '1' }), ev({ d: '2' })], { kind: 'json' });
  assert.equal(j.hits.length, 0);
  assert.deepEqual(j.noCommonField, { other: 1 });
  const kw = runRules(compile(rule(`    kw:\n        - 'x'\n    condition: kw`, '    product: cisco')), [ev({ c: 'x' })], { kind: 'json' });
  assert.match(kw.notApplicable[0].reason, /keyword rule for the product “cisco”/);
  // step-by-step run: same summary as runRules
  const run = sigmaRunner(rules, { kind: 'windows' });
  run.feed(ev({ Channel: SYSMON, EventID: '1', OriginalFileName: 'X' }));
  assert.equal(run.done().hits[0].count, 1);
});

// ---------- Readers: Windows ----------
const SYS = 'Microsoft-Windows-Sysmon/Operational';
const PROC = rule(String.raw`    sel:
        Image|endswith: '\cmd.exe'
        CommandLine|contains: 'whoami'
    condition: sel`, '    product: windows\n    category: process_creation', 'Cmd whoami');
const xmlEvent = (q = "'") => `<Event xmlns=${q}http://schemas.microsoft.com/win/2004/08/events/event${q}><System><Provider Name=${q}Microsoft-Windows-Sysmon${q} Guid=${q}{5770385f-c22a-43e0-bf4c-06f5698ffbd9}${q}/><EventID>1</EventID><TimeCreated SystemTime=${q}2024-01-02T03:04:05.000Z${q}/><EventRecordID>7</EventRecordID><Channel>${SYS}</Channel><Computer>pc</Computer><Security UserID=${q}S-1-5-18${q}/></System><EventData><Data Name=${q}Image${q}>C:\\Windows\\System32\\cmd.exe</Data><Data Name=${q}CommandLine${q}>cmd /c echo &amp; whoami</Data></EventData></Event>`;
test('Sigma: Windows as XML (wevtutil, Splunk), UTF-16LE, text outside events counted', () => {
  const xml = `<?xml version="1.0" encoding="utf-8"?>\n<Events>\n${xmlEvent("'")}\nstray text\n${xmlEvent('"')}\n</Events>\n`;
  const a = onLog(PROC, xml);
  assert.equal(a.lg.log.kind, 'windows');
  assert.equal(a.n, 2);
  assert.equal(a.r.hits[0].events[0].time, '2024-01-02T03:04:05.000Z');
  assert.equal(a.r.hits[0].events[0].fields.get('commandline')?.[0], 'cmd /c echo & whoami');
  assert.equal(a.r.hits[0].events[0].fields.get('securityuserid')?.[0], 'S-1-5-18');
  assert.match(Object.keys(a.lg.skipped).join(), /text lines outside XML events/);
  const u = onLog(PROC, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, 'utf16le')]));
  assert.equal(u.n, 2);
  assert.match(u.lg.notes.join(), /UTF-16LE converted/);
});

test('Sigma: Windows as JSON (evtx_dump “Record N”, Velociraptor, Winlogbeat 7+ and 6, NXLog, Elasticsearch, Splunk export)', () => {
  const data = { Image: 'C:\\Windows\\System32\\cmd.exe', CommandLine: 'cmd /c whoami' };
  const forms: [string, string][] = [
    ['evtx_dump', `Record 1\n${JSON.stringify({ Event: { '#attributes': { xmlns: 'x' }, System: { Provider: { '#attributes': { Name: 'Microsoft-Windows-Sysmon' } }, EventID: 1, Channel: SYS, TimeCreated: { '#attributes': { SystemTime: '2024-01-02T03:04:05Z' } } }, EventData: data } }, null, 2)}\n`],
    ['Velociraptor', JSON.stringify({ System: { EventID: { Value: 1 }, Channel: SYS, Provider: { Name: 'Microsoft-Windows-Sysmon' } }, EventData: data }) + '\n'],
    ['Winlogbeat', JSON.stringify({ '@timestamp': '2024-01-02T03:04:05Z', winlog: { channel: SYS, event_id: 1, provider_name: 'Microsoft-Windows-Sysmon', event_data: data } }) + '\n'],
    ['Winlogbeat 6', JSON.stringify({ '@timestamp': '2024-01-02T03:04:05Z', event_id: 1, log_name: SYS, source_name: 'Microsoft-Windows-Sysmon', event_data: data }) + '\n'],
    ['NXLog', JSON.stringify({ EventTime: '2024-01-02 03:04:05', EventID: 1, Channel: SYS, SourceName: 'Microsoft-Windows-Sysmon', ...data }) + '\n'],
    ['Elasticsearch', JSON.stringify({ hits: { hits: [{ _source: { winlog: { channel: SYS, event_id: 1, event_data: data } } }] } })],
    ['Splunk export', JSON.stringify({ preview: false, result: { _raw: xmlEvent('"').replace('cmd /c echo &amp; whoami', 'cmd /c whoami') } }) + '\n'],
  ];
  for (const [name, text] of forms) { const a = onLog(PROC, text); assert.equal(a.lg.log.kind, 'windows', name); assert.equal(a.n, 1, name); }
});

test('Sigma: damaged EVTX — blocks without a signature, announced records not reached, trailing bytes counted', () => {
  const hdr = Buffer.alloc(4096); hdr.write('ElfFile\0', 0, 'latin1');
  const c1 = Buffer.alloc(65536); c1.write('ElfChnk\0', 0, 'latin1'); c1.writeBigUInt64LE(1n, 24); c1.writeBigUInt64LE(3n, 32);
  const lg = sigmaEvents(Buffer.concat([hdr, c1, Buffer.alloc(65536), Buffer.alloc(65536, 0x41), Buffer.alloc(100, 7)]));
  assert.equal([...lg.events].length, 0);
  const sk = Object.entries(lg.skipped).map(([k, v]) => `${v} ${k.split(' ').slice(0, 3).join(' ')}`).sort();
  assert.deepEqual(sk, ['1 64 KiB EVTX', '100 bytes at the', '3 EVTX records announced']);
});

// ---------- Readers: Linux ----------
test('Sigma: Sysmon for Linux and syslog (service by program: sshd, auth), Cisco, unrecognized products', () => {
  const sysmon = `Jan  2 03:04:05 host sysmon: <Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>1</EventID><TimeCreated SystemTime="2024-01-02T03:04:05.000000000Z"/><EventRecordID>10</EventRecordID><Channel>Linux-Sysmon/Operational</Channel><Computer>host</Computer><Security UserId="0"/></System><EventData><Data Name="Image">/usr/bin/whoami</Data><Data Name="CommandLine">whoami</Data></EventData></Event>`;
  const log = `${sysmon}\nJan  2 03:04:06 host sshd[123]: Failed password for root from 192.0.2.1 port 22 ssh2\n`;
  const proc = onLog(rule(`    sel:\n        Image|endswith: '/whoami'\n    condition: sel`, '    product: linux\n    category: process_creation'), log);
  assert.equal(proc.lg.log.kind, 'linux');
  assert.equal(proc.n, 1);
  const kw = (svc: string) => onLog(rule(`    kw:\n        - 'Failed password'\n    condition: kw`, `    product: linux\n    service: ${svc}`), log);
  assert.equal(kw('sshd').n, 1);
  assert.equal(kw('auth').n, 1);
  assert.equal(kw('syslog').n, 1);
  assert.equal(kw('cron').n, 0);
  assert.deepEqual(kw('cron').r.emptySources, [{ source: 'linux / service cron', rules: 1 }]);
  assert.equal(onLog(rule(`    sel:\n        A: '1'\n    condition: sel`), log).why, 'rule written for Windows');
  const cisco = onLog(rule(`    kw:\n        - 'no access-session port-control'\n    condition: kw`, '    product: cisco\n    service: aaa'), '172.16.5.10 6705: Feb 17 13:40:03.673: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:no access-session port-control\n');
  assert.equal(cisco.lg.log.kind, 'text');
  assert.equal(cisco.n, 1);
  const pan = onLog(rule(`    kw:\n        - 'THREAT'\n    condition: kw`, '    product: paloalto'), '1,2024/01/02 03:04:05,0123,THREAT,url\n');
  assert.equal(pan.why, 'product “paloalto”: not recognized in the lines of this log');
  assert.equal(onLog(rule(`    sel:\n        A: '1'\n    condition: sel`, '    product: cisco'), 'line\n').why, 'the rule reads named fields: text lines have none');
});

test('Sigma: auditd (decoded hexadecimal, “node=”, date), Kubernetes', () => {
  const audit = 'node=host1 type=EXECVE msg=audit(1700000000.123:42): argc=2 a0="cat" a1=2F6574632F736861646F77\ntype=PROCTITLE msg=audit(1700000000.123:42): proctitle=636174002F6574632F736861646F77\n';
  const a = onLog(rule(`    sel:\n        type: EXECVE\n        a1|contains: '/etc/shadow'\n    condition: sel`, '    product: linux\n    service: auditd'), audit);
  assert.equal(a.lg.log.kind, 'auditd');
  assert.equal(a.n, 1);
  assert.equal(a.r.hits[0].events[0].fields.get('node')?.[0], 'host1');
  assert.equal(a.r.hits[0].events[0].time, '2023-11-14T22:13:20.000Z');
  assert.equal(onLog(rule(`    sel:\n        proctitle: 'cat /etc/shadow'\n    condition: sel`, '    product: linux\n    service: auditd'), audit).n, 1);
  const k8s = JSON.stringify({ kind: 'Event', apiVersion: 'audit.k8s.io/v1', level: 'Metadata', verb: 'create', objectRef: { resource: 'cronjobs', namespace: 'default' }, user: { username: 'admin' }, requestReceivedTimestamp: '2024-01-02T03:04:05Z' });
  const k = onLog(rule(`    sel:\n        verb: create\n        objectRef.resource: cronjobs\n    condition: sel`, '    product: kubernetes\n    service: audit'), k8s + '\n');
  assert.equal(k.lg.log.kind, 'kubernetes');
  assert.equal(k.n, 1);
});

// ---------- Readers: cloud ----------
test('Sigma: AWS CloudTrail (“Records”) and OCSF from Amazon Security Lake mapped to the CloudTrail names', () => {
  const ct = JSON.stringify({ Records: [{ eventVersion: '1.08', eventSource: 'cloudtrail.amazonaws.com', eventName: 'DeleteTrail', awsRegion: 'us-east-1', userIdentity: { type: 'Root' }, eventTime: '2024-01-02T03:04:05Z' }] });
  const y = rule(`    sel:\n        eventSource: cloudtrail.amazonaws.com\n        eventName:\n            - DeleteTrail\n            - StopLogging\n    condition: sel`, '    product: aws\n    service: cloudtrail');
  const a = onLog(y, ct);
  assert.deepEqual(a.lg.log, { kind: 'json', product: 'aws' });
  assert.equal(a.n, 1);
  assert.equal(onLog(rule(`    sel:\n        eventType: x\n    condition: sel`, '    product: okta\n    service: okta'), ct).why, 'product “okta”');
  const ocsf = JSON.stringify({ metadata: { product: { name: 'CloudTrail', vendor_name: 'AWS' } }, time: 1733908565000, api: { operation: 'StopLogging', service: { name: 'cloudtrail.amazonaws.com' } }, actor: { user: { type: 'AssumedRole' } }, unmapped: { 'userIdentity.sessionContext.sessionIssuer.type': 'Role' } });
  const o = onLog(y, ocsf);
  assert.equal(o.n, 1);
  assert.equal(o.r.hits[0].events[0].time, '2024-12-11T09:16:05.000Z');
  assert.equal(onLog(rule(`    sel:\n        userIdentity.type: AssumedRole\n        userIdentity.sessionContext.sessionIssuer.type: Role\n    condition: sel`, '    product: aws\n    service: cloudtrail'), ocsf).n, 1);
});

test('Sigma: Google Cloud under its three namings (native, Filebeat, flat Splunk export) and Workspace', () => {
  const policy = rule(`    sel:\n        data.protoPayload.authorizationInfo.permission: 'accesscontextmanager.accessPolicies.delete'\n        data.protoPayload.authorizationInfo.granted: 'true'\n        data.protoPayload.serviceName: 'accesscontextmanager.googleapis.com'\n    condition: sel`, '    product: gcp\n    service: gcp.audit');
  const native = JSON.stringify({ protoPayload: { '@type': 'type.googleapis.com/google.cloud.audit.AuditLog', serviceName: 'accesscontextmanager.googleapis.com', methodName: 'DeleteAccessPolicy', authorizationInfo: [{ permission: 'accesscontextmanager.accessPolicies.delete', granted: true }] }, logName: 'projects/p/logs/cloudaudit.googleapis.com%2Factivity', resource: { type: 'audited_resource' }, timestamp: '2024-01-02T03:04:05Z' });
  const a = onLog(policy, native);
  assert.deepEqual(a.lg.log, { kind: 'json', product: 'gcp' });
  assert.equal(a.n, 1);
  const method = (f: string) => rule(`    sel:\n        ${f}: 'v1.compute.instances.delete'\n    condition: sel`, '    product: gcp\n    service: gcp.audit');
  const filebeat = JSON.stringify({ '@timestamp': '2024-01-02T03:04:05Z', gcp: { audit: { method_name: 'v1.compute.instances.delete', service_name: 'compute.googleapis.com' } } });
  const splunk = JSON.stringify({ preview: false, result: { 'data.protoPayload.methodName': 'v1.compute.instances.delete', 'data.protoPayload.serviceName': 'compute.googleapis.com', 'data.protoPayload.authorizationInfo{}.permission': 'compute.instances.delete' } });
  const nat2 = JSON.stringify({ protoPayload: { '@type': 'type.googleapis.com/google.cloud.audit.AuditLog', methodName: 'v1.compute.instances.delete', serviceName: 'compute.googleapis.com' }, logName: 'cloudaudit.googleapis.com/activity', resource: { type: 'k8s_cluster' } });
  for (const [name, text] of [['native', nat2], ['Filebeat', filebeat], ['Splunk export', splunk]]) for (const f of ['gcp.audit.method_name', 'protoPayload.methodName', 'data.protoPayload.methodName']) assert.equal(onLog(method(f), text).n, 1, `${name} ${f}`);
  // fields of the log entry looked up under “protoPayload” by a SigmaHQ rule
  assert.equal(onLog(rule(`    sel:\n        data.protoPayload.resource.type: 'k8s_cluster'\n        data.protoPayload.logName: 'cloudaudit.googleapis.com/activity'\n    condition: sel`, '    product: gcp\n    service: gcp.audit'), nat2).n, 1);
  const ws = JSON.stringify({ kind: 'admin#reports#activity', id: { time: '2024-01-02T03:04:05Z', applicationName: 'admin' }, events: [{ type: 'SECURITY_SETTINGS', name: 'ENFORCE_STRONG_AUTHENTICATION', parameters: [{ name: 'NEW_VALUE', value: 'false' }] }] });
  const w = onLog(rule(`    sel:\n        eventService: admin.googleapis.com\n        eventName: ENFORCE_STRONG_AUTHENTICATION\n        new_value: 'false'\n    condition: sel`, '    product: gcp\n    service: google_workspace.admin'), ws);
  assert.equal(w.n, 1);
  assert.equal(w.r.hits[0].events[0].time, '2024-01-02T03:04:05Z');
  assert.equal(onLog(rule(`    sel:\n        eventName: x\n    condition: sel`, '    product: gcp\n    service: google_workspace.login'), ws).r.emptySources.length, 1);
});

test('Sigma: Azure (“records” batch, Event Hub format { value }), Okta, Microsoft 365, GitHub, Bitbucket, OpenCanary', () => {
  const role = rule(`    sel:\n        operationName: MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE\n    condition: sel`, '    product: azure\n    service: activitylogs');
  assert.equal(onLog(role, JSON.stringify({ records: [{ time: '2024-01-02T03:04:05Z', resourceId: '/SUBSCRIPTIONS/X', operationName: 'MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE', category: 'Administrative', resultType: 'Success', properties: { a: 'b' } }] })).n, 1);
  assert.equal(onLog(role, JSON.stringify({ operationName: { value: 'Microsoft.Authorization/roleAssignments/write', localizedValue: 'Create role assignment' }, resourceId: '/subscriptions/x', eventTimestamp: '2024-01-02T03:04:05Z', category: { value: 'Administrative' } })).n, 1);
  const cases: [string, string, string][] = [
    ['    product: okta\n    service: okta', `    sel:\n        eventType: security.threat.detected\n    condition: sel`, JSON.stringify({ eventType: 'security.threat.detected', actor: { alternateId: 'a' }, published: '2024-01-02T03:04:05Z', outcome: { result: 'DENY' } })],
    ['    product: m365\n    service: exchange', `    sel:\n        Operation: New-InboxRule\n    condition: sel`, JSON.stringify({ CreationTime: '2024-01-02T03:04:05', Operation: 'New-InboxRule', Workload: 'Exchange', RecordType: 1 })],
    ['    product: github\n    service: audit', `    sel:\n        action: repo.destroy\n    condition: sel`, JSON.stringify({ action: 'repo.destroy', actor: 'x', org: 'o', '@timestamp': 1700000000000 })],
    ['    product: bitbucket\n    service: audit', `    sel:\n        auditType.category: Permissions\n        auditType.action: Global permission remove\n    condition: sel`, JSON.stringify({ auditType: { category: 'Permissions', action: 'Global permission remove' }, timestamp: 1700000000000 })],
    ['    product: opencanary', `    sel:\n        logtype: 4002\n    condition: sel`, JSON.stringify({ logtype: 4002, dst_host: '10.0.0.1', utc_time: '2024-01-02 03:04:05.000000', logdata: { USERNAME: 'root' } })],
  ];
  for (const [ls, det, text] of cases) { const a = onLog(rule(det, ls), text + '\n'); assert.equal(a.n, 1, ls); assert.ok(a.lg.log.product, ls); }
});

test('Sigma: Zeek as JSON (strict service, “_path” or inferred from the fields) and as TSV (sets, empty, unset)', () => {
  const zeek = [
    JSON.stringify({ _path: 'dns', ts: 1700000000.1, uid: 'C1', 'id.orig_h': '10.0.0.2', query: 'evil.example', qtype_name: 'TXT' }),
    JSON.stringify({ ts: 1700000000.2, uid: 'C2', 'id.orig_h': '10.0.0.2', 'id.resp_p': 3389, conn_state: 'SF', proto: 'tcp', duration: 1.0 }),
  ].join('\n') + '\n';
  const z = (ls: string, det: string) => onLog(rule(det, ls), zeek);
  assert.equal(z('    product: zeek\n    service: dns', `    sel:\n        query|endswith: '.example'\n    condition: sel`).n, 1);
  assert.equal(z('    product: zeek\n    service: conn', `    sel:\n        id.resp_p: 3389\n    condition: sel`).n, 1);
  assert.equal(z('    category: dns', `    sel:\n        query|endswith: '.example'\n    condition: sel`).n, 1);
  // strict service: a negation for a missing service flags nothing
  const http = z('    product: zeek\n    service: http', `    sel:\n        method: GET\n    condition: not sel`);
  assert.equal(http.n, 0);
  assert.deepEqual(http.r.emptySources, [{ source: 'zeek / service http', rules: 1 }]);
  const tsv = '#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tdns\n#fields\tts\tuid\tid.orig_h\tquery\tanswers\n#types\ttime\tstring\taddr\tstring\tvector[string]\n1700000000.1\tC1\t10.0.0.2\tevil.example\t1.2.3.4,5.6.7.8\n1700000000.2\tC2\t10.0.0.3\t-\t(empty)\nvalues\ttoo\tmany\n';
  const t = onLog(rule(`    sel:\n        answers: '5.6.7.8'\n    condition: sel`, '    product: zeek\n    service: dns'), tsv);
  assert.equal(t.lg.format, 'Zeek log (TSV)');
  assert.equal(t.n, 1);
  assert.equal(t.r.scanned, 2);
  assert.match(Object.keys(t.lg.skipped).join(), /number of values differs/);
  assert.equal(onLog(rule(`    sel:\n        query: null\n    condition: sel`, '    product: zeek\n    service: dns'), tsv).n, 1);
});

// ---------- Readers: web, proxy, key=value, text ----------
test('Sigma: IIS (W3C, “+” in user agents), W3C proxy (rebuilt URL), Apache and Nginx (combined, vhost), Squid', () => {
  const iis = '#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2024-01-02 03:04:05\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n2024-01-02 03:04:05 10.0.0.1 GET /owa/auth/x.aspx cmd=whoami 443 - 192.0.2.4 Mozilla/5.0+(Windows+NT) - 200 0 0 15\n';
  const web = (det: string) => rule(det, '    category: webserver');
  const a = onLog(web(`    sel:\n        cs-uri-query|contains: 'cmd=whoami'\n        c-useragent|contains: 'Mozilla/5.0 (Windows NT)'\n    condition: sel`), iis);
  assert.equal(a.lg.log.kind, 'webserver');
  assert.equal(a.n, 1);
  assert.equal(a.r.hits[0].events[0].time, '2024-01-02T03:04:05Z');
  assert.equal(onLog(web(`    sel:\n        cs-uri-query|endswith: 'x.aspx?cmd=whoami'\n    condition: sel`), iis).n, 1);
  const elff = '#Software: SGOS 6.7\n#Fields: date time time-taken c-ip cs-username s-action sc-status cs-method cs-uri-scheme cs-host cs-uri-port cs-uri-path cs-uri-query cs(User-Agent)\n2024-01-02 03:04:05 10 10.0.0.2 - TCP_NC_MISS 200 GET http evil.example 80 /payload.ps1 ?a=1 "Mozilla/5.0 (X)"\n';
  const proxy = (det: string, text: string) => onLog(rule(det, '    category: proxy'), text);
  const p = proxy(`    sel:\n        c-uri-extension: ps1\n        cs-host: evil.example\n        c-uri: 'http://evil.example/payload.ps1?a=1'\n        c-useragent|contains: '(X)'\n    condition: sel`, elff);
  assert.equal(p.lg.log.kind, 'proxy');
  assert.equal(p.n, 1);
  const apache = '192.0.2.4 - - [02/Jan/2024:03:04:05 +0000] "GET /cgi-bin/x.cgi?cmd=id HTTP/1.1" 200 123 "-" "curl/8.0"\nwww.example.com:443 192.0.2.5 - - [02/Jan/2024:03:04:06.250 +0100] "GET /a HTTP/1.1" 404 0 "-" "x"\n';
  const ap = onLog(web(`    sel:\n        cs-uri-query|contains: 'cmd=id'\n        c-useragent|startswith: 'curl/'\n    condition: sel`), apache);
  assert.equal(ap.n, 1);
  assert.equal(ap.r.hits[0].events[0].time, '2024-01-02T03:04:05+00:00');
  const vh = onLog(web(`    sel:\n        cs-host: www.example.com\n        sc-status: 404\n    condition: sel`), apache);
  assert.equal(vh.n, 1);
  assert.equal(vh.r.hits[0].events[0].time, '2024-01-02T03:04:06.250+01:00');
  const squid = '1700000000.123    150 10.0.0.2 TCP_MISS/200 1234 GET http://evil.example/a.exe - HIER_DIRECT/203.0.113.9 application/octet-stream\n';
  const s = proxy(`    sel:\n        c-uri-extension: exe\n        cs-host: evil.example\n        dst_ip: 203.0.113.9\n    condition: sel`, squid);
  assert.equal(s.lg.format, 'Squid access log');
  assert.equal(s.n, 1); // “HIER_DIRECT/203.0.113.9”: contacted server → r-ip and dst_ip
  assert.equal(s.r.hits[0].events[0].fields.get('s-hierarchy')?.[0], 'HIER_DIRECT');
  assert.equal(proxy(`    sel:\n        s-supplier-name: parent.example\n    condition: sel`, squid.replace('HIER_DIRECT/203.0.113.9', 'FIRSTUP_PARENT/parent.example')).n, 1);
  assert.equal(onLog(rule(`    sel:\n        c-uri: x\n    condition: sel`, '    category: proxy'), apache).why, 'rule not written for a web server log');
  assert.equal(onLog(rule(`    sel:\n        c-uri: x\n    condition: sel`, '    category: webserver'), squid).why, 'rule not written for a proxy log');
});

test('Sigma: FortiGate (product and service read from the line), unknown key=value, plain text, gzip, binary refused, damaged JSON counted', () => {
  const forti = 'date=2024-01-02 time=03:04:05 devname="FW1" devid="FGT60F" logid="0100044547" type="event" subtype="system" level="information" action="Add" cfgpath="system.admin" cfgobj="evil" msg="Add system.admin evil"\n';
  const f = onLog(rule(`    sel:\n        action: Add\n        cfgpath: system.admin\n    condition: sel`, '    product: fortigate\n    service: event'), forti);
  assert.deepEqual(f.lg.log, { kind: 'kv', product: 'fortigate' });
  assert.equal(f.n, 1);
  assert.equal(f.r.hits[0].events[0].time, '2024-01-02T03:04:05');
  assert.equal(onLog(rule(`    sel:\n        action: Add\n    condition: sel`, '    product: fortigate\n    service: traffic'), forti).n, 0);
  const kv = onLog(rule(`    sel:\n        action: Add\n    condition: sel`, '    category: x'), 'a=1 b=2 action=Add\n');
  assert.equal(kv.lg.log.kind, 'kv');
  assert.equal(kv.n, 1);
  const txt = onLog(rule(`    kw:\n        - mimikatz\n    condition: kw`, ''), 'hello world MimiKatz\n');
  assert.equal(txt.lg.log.kind, 'text');
  assert.equal(txt.n, 1);
  const gz = onLog(rule(`    kw:\n        - mimikatz\n    condition: kw`, ''), gzipSync('hello mimikatz\n'));
  assert.equal(gz.n, 1);
  assert.match(gz.lg.notes.join(), /gzip/);
  assert.throws(() => sigmaEvents(Buffer.from([0x1f, 0x8b, 8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9])), /unreadable gzip/);
  assert.throws(() => sigmaEvents(Buffer.alloc(1000, 1)), /unrecognized/);
  const bad = sigmaEvents(Buffer.from('{"a":1}\nnot json\n{"a":2,}\n{"a":\n'));
  assert.equal([...bad.events].length, 1);
  assert.deepEqual(Object.keys(bad.skipped).map((k) => k.split(' (')[0]).sort(), ['invalid JSON objects', 'lines outside JSON objects', 'truncated or invalid JSON objects']);
  assert.equal(bad.at.pos > 0 && bad.size > 0, true);
});

// ---------- Tool ----------
test('sigma tool: rules as text, folder (non-YAML files and unread documents stated), pipeline, level, errors', async () => {
  const log = put('sigma/access.log', '192.0.2.4 - - [02/Jan/2024:03:04:05 +0000] "GET /cgi-bin/x.cgi?cmd=id HTTP/1.1" 200 123 "-" "curl/8.0"\n');
  const y = rule(`    sel:\n        cs-uri-query|contains: 'cmd=id'\n    condition: sel`, '    category: webserver', 'Command in the URL');
  const o = await call('sigma', { target: log, rules: y });
  assert.equal(o.data.log.format, 'Apache or Nginx access log');
  assert.equal(o.data.alerts[0].title, 'Command in the URL');
  assert.equal(o.data.alerts[0].events, 1);
  assert.deepEqual(o.data.alerts[0].techniques, ['T1059.001']);
  assert.equal(o.data.alerts[0].examples[0].fields['cs-method'], 'GET');
  put('sigma/rules/a.yml', y);
  put('sigma/rules/readme.txt', 'x');
  put('sigma/rules/b.yml', 'title: Corr\ncorrelation:\n    type: event_count\n');
  const d = await call('sigma', { target: log, file: put('sigma/rules/c.yml', rule(`    sel:\n        x: '1'\n    condition: sel`, '    product: windows', 'Windows')).replace(/c\.yml$/, ''), level: 'informational' });
  assert.equal(d.data.rules.files, 3);
  assert.equal(d.data.rules.ignored_non_yaml_files, 1);
  assert.match(d.data.rules.unread_documents[0].reason, /correlation/);
  assert.equal(d.data.rules.not_applicable_to_this_log, 1);
  const hi = await call('sigma', { target: log, rules: y.replace('level: high', 'level: low'), level: 'medium' });
  assert.equal(hi.data.rules.kept_by_level, 0);
  const pipe = put('sigma/pipe.yml', 'name: renaming\ntransformations:\n    - type: field_name_mapping\n      mapping:\n          Query: cs-uri-query\n');
  const pp = await call('sigma', { target: log, rules: rule(`    sel:\n        Query|contains: 'cmd=id'\n    condition: sel`, '    category: webserver'), pipeline: [pipe] });
  assert.equal(pp.data.rules.pipelines[0].name, 'renaming');
  assert.equal(pp.data.alerts[0].events, 1);
  await assert.rejects(call('sigma', { target: log }), /rules.*file/);
  await assert.rejects(call('sigma', { target: log, rules: y, pipeline: [put('sigma/empty.yml', 'name: x\n')] }), /Unreadable pipeline/);
  await assert.rejects(call('sigma', { target: put('sigma/bin.dat', Buffer.alloc(2000, 1)), rules: y }), /Log unreadable for Sigma/);
});
