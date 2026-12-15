// E-mail: MIME messages (attached message, RFC 2231 names, character sets, winmail.dat), mbox mailboxes, Outlook
// messages (MSG) and TNEF. Fixtures built from the public specifications (RFC 5322, 2045, 2047, 2231; MS-CFB,
// MS-OXMSG, MS-OXTNEF, MS-OXRTFCP); no real message.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cat, cfb, data, put, u16, u32, u64 } from './helpers.ts';
import { identify } from '../src/formats/identify.ts';
import { openArchive } from '../src/archive/archive.ts';
import { lzfu, param } from '../src/formats/email.ts';

const hex4 = (n: number) => n.toString(16).toUpperCase().padStart(4, '0');
const paths = (b: Buffer, name: string) => openArchive(b, identify(b, name).type, name)!.entries.map((e) => e.path);
const entry = (b: Buffer, name: string, path: string) => openArchive(b, identify(b, name).type, name)!.entries.find((e) => e.path === path)!.read();
const exe = cat('MZ', Buffer.alloc(126));

// ---------- TNEF (MS-OXTNEF) ----------
const attr = (level: number, id: number, d: Buffer) => { let s = 0; for (const x of d) s = (s + x) & 0xffff; return cat([level], u32(id), u32(d.length), d, u16(s)); };
const mapi = (...ps: [number, number, Buffer][]) => cat(u32(ps.length), ...ps.map(([type, id, v]) => cat(u16(type), u16(id), u32(1), u32(v.length), v, Buffer.alloc((4 - (v.length % 4)) % 4))));
const winmail = cat(u32(0x223e9f78), u16(1),
  attr(1, 0x00018004, Buffer.from('Quarterly figures\0', 'latin1')),
  attr(1, 0x0002800c, Buffer.from('See the attached workbook: https://files.example/q4', 'latin1')),
  attr(2, 0x00069002, Buffer.alloc(14)),
  attr(2, 0x00018010, Buffer.from('QUARTE~1.XLS\0', 'latin1')),
  attr(2, 0x0006800f, Buffer.from('xlsm workbook bytes', 'latin1')),
  attr(2, 0x00069005, mapi([0x001f, 0x3707, Buffer.from('Quarterly report.xlsm\0', 'utf16le')])));

// ---------- Outlook message (MS-OXMSG) ----------
const props = (skip: number, ps: [number, number, Buffer][]) => cat(Buffer.alloc(skip), ...ps.map(([id, type, v]) => cat(u32((id << 16) | type), u32(6), v, Buffer.alloc(8 - v.length))));
const ft = (iso: string) => u64(BigInt(Date.parse(iso)) * 10000n + 116444736000000000n);
const S = (base: string, id: number, s: string): [string, Buffer] => [`${base}__substg1.0_${hex4(id)}001F`, Buffer.from(`${s}\0`, 'utf16le')];
function outlook(): Buffer {
  const A0 = '__attach_version1.0_#00000000/', A1 = '__attach_version1.0_#00000001/', IN = `${A1}__substg1.0_3701000D/`, R0 = '__recip_version1.0_#00000000/';
  return cfb(Object.fromEntries([
    ['__properties_version1.0', props(32, [[0x0039, 0x0040, ft('2026-12-01T09:30:00Z')], [0x0e06, 0x0040, ft('2026-12-01T09:31:00Z')], [0x3ffd, 0x0003, u32(65001)]])],
    S('', 0x001a, 'IPM.Note'), S('', 0x0037, 'Invoice 4512'), S('', 0x0c1a, 'Billing'), S('', 0x5d01, 'billing@pay.example'), S('', 0x0e04, 'Alice'),
    S('', 0x1000, 'Pay here: http://pay.example/inv'),
    S('', 0x007d, 'Received: from mx.pay.example by mx.example\r\nAuthentication-Results: mx.example; spf=fail smtp.mailfrom=pay.example\r\nFrom: Billing <billing@pay.example>\r\nReturn-Path: <bounce@other.example>\r\nTo: Alice <alice@example.com>\r\n'),
    [`${R0}__properties_version1.0`, props(8, [[0x0c15, 0x0003, u32(1)]])], S(R0, 0x3001, 'Alice'), S(R0, 0x39fe, 'alice@example.com'),
    [`${A0}__properties_version1.0`, props(8, [[0x3705, 0x0003, u32(1)]])], S(A0, 0x3707, 'invoice.pdf'), [`${A0}__substg1.0_37010102`, exe],
    [`${A1}__properties_version1.0`, props(8, [[0x3705, 0x0003, u32(5)]])], S(A1, 0x3707, 'original.msg'),
    [`${IN}__properties_version1.0`, props(24, [])], S(IN, 0x0037, 'Original message'), S(IN, 0x1000, 'Inner body'),
  ]));
}

test('e-mail: sender and route, attached message with its headers, RFC 2231 name, character sets, winmail.dat, concerns', async () => {
  const inner = 'Received: from relay.corp.example by mx.example\r\nFrom: CEO <ceo@corp.example>\r\nTo: finance@corp.example\r\nSubject: Wire transfer\r\n\r\nSend it today.\r\n';
  const eml = [
    'Return-Path: <bounce@mailer.example>',
    'Received: from mailer.example by mx.example; Mon, 1 Dec 2026 09:00:00 +0000',
    'Authentication-Results: mx.example; spf=softfail smtp.mailfrom=mailer.example; dkim=pass header.d=mailer.example; dmarc=fail',
    'From: "support@paypal.com" <alert@paypa1-security.example>',
    'To: victim@example.com',
    'Subject: =?utf-8?q?Caf=C3=A9?= =?utf-8?q?_menu?=',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="OUT"',
    '',
    '--OUT',
    'Content-Type: multipart/alternative; boundary="ALT"',
    '',
    '--ALT',
    'Content-Type: text/plain; charset=iso-8859-1',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    'Your invoice for the caf=E9 is ready.',
    '--ALT',
    'Content-Type: text/html; charset=utf-8',
    '',
    '<p>Check <a href="http://evil.example/login">http://bank.example</a> or <a href="http://192.0.2.7/x">here</a>.</p>',
    '--ALT--',
    '--OUT',
    'Content-Type: application/octet-stream',
    "Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf.exe",
    'Content-Transfer-Encoding: base64',
    '',
    exe.toString('base64'),
    '--OUT',
    'Content-Type: message/rfc822',
    '',
    inner,
    '--OUT',
    'Content-Type: application/ms-tnef; name="winmail.dat"',
    'Content-Transfer-Encoding: base64',
    '',
    winmail.toString('base64'),
    '--OUT--',
    '',
  ].join('\r\n');
  const f = put('phish.eml', eml), d = await data('decode', { target: f });
  assert.equal(d.format, 'E-mail message');
  assert.equal(d.from, '"support@paypal.com" <alert@paypa1-security.example>');
  assert.equal(d.to, 'victim@example.com');
  assert.equal(d.subject, 'Café menu', 'adjacent encoded words without the space between them');
  assert.match(d.text, /Your invoice for the café is ready\./, 'quoted-printable body in its declared character set');
  const names = d.parts.map((p: any) => p.name);
  for (const n of ['résumé.pdf.exe', 'message-1.eml', 'winmail.dat', 'Quarterly report.xlsm']) assert.ok(names.includes(n), `${n} in ${names}`);
  assert.equal(d.parts.find((p: any) => p.name === 'Quarterly report.xlsm').inside, 'winmail.dat');
  assert.equal(d.attached_messages[0].subject, 'Wire transfer', 'the attached message keeps its own headers');
  assert.equal(d.attached_messages[0].path.length, 1);
  for (const c of ['the sender\'s display name shows another address (support@paypal.com) than the real one (alert@paypa1-security.example)', 'Return-Path (mailer.example) differs from the sender (paypa1-security.example)', 'spf=softfail', 'dmarc=fail', 'link displayed as bank.example but leading to evil.example', 'link to a bare IP address: 192.0.2.7', 'double extension: résumé.pdf.exe', 'attachment of a type that can run code: Quarterly report.xlsm']) assert.ok(d.concerns.includes(c), `${c}\n${d.concerns.join('\n')}`);
  assert.ok(!d.concerns.some((c: string) => /dkim=/.test(c)), 'a passing DKIM is not a concern');
  assert.ok(d.links.includes('https://files.example/q4'), 'links of the winmail.dat body');
  const list = paths(Buffer.from(eml, 'latin1'), 'phish.eml');
  for (const p of ['résumé.pdf.exe', 'message-1.eml', 'message-1/part1.txt', 'winmail.dat', 'winmail.dat (content)/Quarterly report.xlsm']) assert.ok(list.includes(p), `${p} in ${list}`);
  assert.deepEqual(entry(Buffer.from(eml, 'latin1'), 'phish.eml', 'résumé.pdf.exe'), exe);
});

test('e-mail: header parameters (RFC 2231 continuations, quoted pairs) and a disguised program', async () => {
  assert.equal(param("attachment; filename*0*=UTF-8''%E2%82%AC; filename*1*=%20rates.pdf", 'filename'), '€ rates.pdf');
  assert.equal(param('attachment; filename="a \\"b\\".txt"', 'filename'), 'a "b".txt');
  assert.equal(param('text/plain; charset=UTF-8; format=flowed', 'charset'), 'UTF-8');
  const rlo = String.fromCharCode(0x202e), name = `report${rlo}fdp.exe`;
  const eml = `From: a@x.example\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: application/pdf; name="${name}"\r\nContent-Transfer-Encoding: base64\r\n\r\n${exe.toString('base64')}\r\n--B\r\nContent-Type: application/pdf; name="scan.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n${exe.toString('base64')}\r\n--B--\r\n`;
  const d = await data('decode', { target: put('rlo.eml', Buffer.from(eml, 'utf8')) });
  assert.ok(d.concerns.some((c: string) => c.startsWith('right-to-left override character') && c.includes('report[RLO]fdp.exe')), d.concerns.join('\n'));
  assert.ok(d.concerns.includes('attachment “scan.pdf” is a Windows program (MZ header)'), d.concerns.join('\n'));
});

test('mbox: every message counted, senders tallied, the first ones analyzed, cut said', async () => {
  const one = (i: number, from: string) => `From ${from} Mon Dec  1 09:0${i}:00 2026\nFrom: ${from}\nTo: team@example.com\nSubject: Message ${i}\n\nBody ${i} http://site${i}.example/\n`;
  const box = one(1, 'a@x.example') + one(2, 'b@y.example') + one(3, 'a@x.example');
  const d = await data('decode', { target: put('box.mbox', box), limit: 2 });
  assert.equal(d.format, 'Mailbox (mbox)');
  assert.equal(d.messages, 3);
  assert.deepEqual(d.senders, { 'a@x.example': 2, 'b@y.example': 1 });
  assert.equal(d.list.first.length, 2);
  assert.equal(d.list.not_shown, 1);
  assert.equal(d.list.first[1].subject, 'Message 2');
  assert.deepEqual(paths(Buffer.from(box), 'box.mbox'), ['message00001/part1.txt', 'message00002/part1.txt', 'message00003/part1.txt']);
});

test('Outlook message (MSG): properties, recipients, internet headers, attachments, attached message, raw streams', async () => {
  const b = outlook();
  assert.equal(identify(b, 'invoice.msg').type, 'msg');
  const d = await data('decode', { target: put('invoice.msg', b) });
  assert.equal(d.format, 'Outlook message (MSG)');
  assert.equal(d.subject, 'Invoice 4512');
  assert.equal(d.from, 'Billing <billing@pay.example>');
  assert.equal(d.date, '2026-12-01T09:30:00.0000000Z');
  assert.equal(d.delivered, '2026-12-01T09:31:00.0000000Z');
  assert.equal(d.class, 'IPM.Note');
  assert.deepEqual(d.recipients, [{ type: 'to', name: 'Alice', address: 'alice@example.com' }]);
  assert.deepEqual(d.path, ['from mx.pay.example by mx.example']);
  assert.ok(d.links.includes('http://pay.example/inv'));
  for (const c of ['spf=fail', 'Return-Path (other.example) differs from the sender (pay.example)', 'attachment “invoice.pdf” is a Windows program (MZ header)']) assert.ok(d.concerns.includes(c), `${c}\n${d.concerns.join('\n')}`);
  const pdf = d.parts.find((p: any) => p.name === 'invoice.pdf');
  assert.equal(pdf.size, exe.length);
  assert.equal(pdf.sha256.length, 64);
  assert.equal(d.attached_messages[0].subject, 'Original message');
  assert.ok(d.parts.find((p: any) => p.name === 'original.msg').size > 0, 'an attached message stored as a storage has its size');
  const list = paths(b, 'invoice.msg');
  for (const p of ['body.txt', 'invoice.pdf', 'original.msg (message)/body.txt', 'streams/__substg1.0_0037001F']) assert.ok(list.includes(p), `${p} in ${list}`);
  assert.deepEqual(entry(b, 'invoice.msg', 'invoice.pdf'), exe);
  assert.equal(entry(b, 'invoice.msg', 'original.msg (message)/body.txt').toString('utf8'), 'Inner body');
});

test('TNEF (winmail.dat): long attachment names, subject, body; a wrong checksum is said', async () => {
  assert.equal(identify(winmail, 'winmail.dat').type, 'tnef');
  const d = await data('decode', { target: put('winmail.dat', winmail) });
  assert.equal(d.format, 'TNEF message (winmail.dat)');
  assert.equal(d.subject, 'Quarterly figures');
  assert.deepEqual(d.parts.filter((p: any) => p.name).map((p: any) => p.name), ['Quarterly report.xlsm']);
  assert.deepEqual(paths(winmail, 'winmail.dat'), ['part1.txt', 'Quarterly report.xlsm']);
  const bad = Buffer.from(winmail); bad[bad.length - 1] ^= 1;
  assert.ok((await data('decode', { target: put('bad/winmail.dat', bad) })).notes.includes('1 attribute with a wrong checksum (read anyway)'));
});

test('compressed RTF (MS-OXRTFCP): the specification example, a reference into the preset dictionary', () => {
  const ex = Buffer.from('2d0000002b0000004c5a4675f1c5c7a703000a007263706731323542320af32068656c090020627705b06c647d0a800fa0', 'hex');
  assert.equal(lzfu(ex).toString('latin1'), '{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n');
  const syn = cat(u32(21), u32(10), 'LZFu', u32(0), [0x21, 0x00, 0x04], ' hi}', [0x0d, 0x90]);
  assert.equal(lzfu(syn).toString('latin1'), '{\\rtf1 hi}');
  assert.equal(lzfu(cat(u32(16), u32(4), 'MELA', u32(0), 'abcd')).toString('latin1'), 'abcd');
});
