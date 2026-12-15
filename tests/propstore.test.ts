// Windows property values: MS-OLEPS typed values and property sets (code pages, dictionary, user-defined section),
// MS-PROPSTORE serialized stores, Office Open XML document properties; through the ole tool for both document kinds.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ooxmlProperties, propertySetStream, propertyStore, typedValue } from '../src/formats/propstore.ts';
import { call, cat, cfb, guidBytes, lpwstr, propertySet, put, storage, tv, u16, u32, u64, zip } from './helpers.ts';

const pad4 = (b: Buffer) => Buffer.concat([b, Buffer.alloc((4 - (b.length % 4)) % 4)]);
/** CodePageString: byte count with its NUL, the bytes (8-bit, or UTF-16 in code page 1200). */
const cpstr = (b: Buffer, nul = 1) => pad4(cat(u32(b.length + nul), b, Buffer.alloc(nul)));
const i4 = (v: number) => tv(3, u32(v));
const ft = (iso: string, frac = 0n) => (BigInt(Date.parse(iso)) + 11_644_473_600_000n) * 10_000n + frac;
/** Windows-1251 bytes of a Cyrillic text. */
const cp1251 = (s: string) => Buffer.from([...s].map((c) => { const x = c.charCodeAt(0); return x >= 0x410 && x <= 0x44f ? x - 0x410 + 0xc0 : x; }));
const SUMMARY = 'F29F85E0-4FF9-1068-AB91-08002B27B3D9', DOC = 'D5CDD502-2E9C-101B-9397-08002B2CF9AE', USER = 'D5CDD505-2E9C-101B-9397-08002B2CF9AE';

test('typed values (MS-OLEPS): integers, reals, currency, dates, decimal, strings in their code page, GUID, blobs, vectors, arrays', () => {
  const v = (b: Buffer, cp = 1252) => typedValue(b, 0, b.length, { cp }).value;
  assert.equal(v(tv(2, u16(0xfffe))), -2);
  assert.equal(v(tv(18, u16(0xfffe))), 65534);
  assert.equal(v(tv(11, u16(0xffff))), true);
  assert.equal(v(tv(16, Buffer.from([0xff, 0, 0, 0]))), -1);
  assert.equal(v(tv(17, Buffer.from([0xff, 0, 0, 0]))), 255);
  assert.equal(v(tv(19, u32(0xffffffff))), 4294967295);
  assert.equal(v(tv(10, u32(0x80070005))), '0x80070005');
  assert.equal(v(tv(5, (() => { const b = Buffer.alloc(8); b.writeDoubleLE(2.5); return b; })())), 2.5);
  assert.equal(v(tv(6, u64(123456))), 12.3456);
  assert.equal(v(tv(7, (() => { const b = Buffer.alloc(8); b.writeDoubleLE(45383.5); return b; })())), '2024-04-01T12:00:00.000Z');
  assert.equal(v(tv(20, u64(-5n))), -5);
  assert.equal(v(tv(21, u64(1n << 60n))), '1152921504606846976');
  assert.equal(v(tv(64, u64(ft('2024-01-02T03:04:05Z', 9n)))), '2024-01-02T03:04:05.0000009Z');
  assert.equal(v(tv(72, guidBytes('00021401-0000-0000-C000-000000000046'))), '00021401-0000-0000-C000-000000000046');
  // DECIMAL: 16 bytes, scale 2, negative: -123.45
  assert.equal(v(tv(14, cat(u16(0), [2, 0x80], u32(0), u64(12345)))), '-123.45');
  assert.equal(v(lpwstr('Grüße 世界')), 'Grüße 世界');
  assert.equal(v(tv(30, cpstr(cp1251('Отчет')))), 'Îò÷åò', 'read in the code page of its set: 1252 here');
  assert.equal(v(tv(30, cpstr(cp1251('Отчет'))), 1251), 'Отчет');
  assert.equal(v(tv(30, cpstr(Buffer.from([0x93, 0xfa, 0x96, 0x7b]))), 932), '日本');
  assert.equal(v(tv(8, cpstr(Buffer.from('Title\0', 'utf16le'), 0)), 1200), 'Title');
  assert.equal(v(tv(65, cat(u32(3), [1, 2, 3, 0]))), '010203');
  assert.equal(v(tv(71, cat(u32(8), u32(0xffffffff), u32(3)))), '4 bytes of clipboard data (format Windows 3)');
  assert.deepEqual(v(tv(0x101f, cat(u32(2), pad4(cat(u32(2), Buffer.from('a\0', 'utf16le'))), pad4(cat(u32(3), Buffer.from('bc\0', 'utf16le')))))), ['a', 'bc']);
  assert.deepEqual(v(tv(0x1002, cat(u32(3), u16(1), u16(2), u16(3), u16(0)))), [1, 2, 3]);
  assert.deepEqual(v(tv(0x100c, cat(u32(2), tv(30, cpstr(Buffer.from('Worksheets'))), i4(2)))), ['Worksheets', 2]);
  assert.deepEqual(v(tv(0x2003, cat(u32(3), u32(1), u32(2), u32(0), u32(10), u32(20)))), [10, 20]);
  assert.equal(v(tv(66, cpstr(Buffer.from('Stream1')))), 'stored in “Stream1”');
  assert.throws(() => v(tv(0x99, u32(1))), /type VT_0x99 not decoded/);
  assert.throws(() => v(tv(31, u32(1000))), /VT_LPWSTR value runs past its end/);
  assert.throws(() => v(tv(0x1003, u32(0xffffffff))), /more than the value holds/);
});

test('property store (MS-PROPSTORE): keys named, named properties, unknown keys kept, damage counted and said', () => {
  const store = cat(
    storage('B9B4B3FC-2B51-4A42-B5D8-324146AFCF25', [[2, lpwstr('C:\\Отчёты\\résumé.docx')]]),
    storage('B725F130-47EF-101A-A5F1-02608C9EEBAC', [[14, tv(64, u64(ft('2024-05-06T07:08:09Z')))], [12, tv(21, u64(1n << 60n))]]),
    storage('9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3', [[5, lpwstr('Microsoft.Office.WINWORD.EXE.15')], [7, tv(11, u16(0xffff))], [99, tv(0x77, u32(1))]]),
    storage(USER, [['MsGrimVersion', lpwstr('1')], ['Revision', lpwstr('7')]]),
    u32(0),
  );
  const s = propertyStore(store);
  assert.deepEqual(s.properties, {
    'System.Link.TargetParsingPath': 'C:\\Отчёты\\résumé.docx',
    'System.DateModified': '2024-05-06T07:08:09.0000000Z',
    'System.Size': '1152921504606846976',
    'System.AppUserModel.ID': 'Microsoft.Office.WINWORD.EXE.15',
    '{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3} 7': true,
    '{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3} 99': { type: 'VT_0x77', raw: '01000000', not_decoded: 'type VT_0x77 not decoded' },
    MsGrimVersion: '1',
    Revision: '7',
  });
  assert.deepEqual(s.limits, ['1 property value of a type not decoded or damaged: given raw (hex)']);
  // A leading store size (DestListPropertyStore) is skipped; a damaged storage stops the reading, said
  assert.deepEqual(propertyStore(cat(u32(store.length), store)).properties, s.properties);
  const bad = propertyStore(cat(storage(USER, [['A', lpwstr('x')]]), u32(500), u32(0x53505331), Buffer.alloc(20)));
  assert.deepEqual(bad.properties, { A: 'x' });
  assert.match(bad.limits[0], /property storage at offset \d+ damaged: 28 bytes of the store not read/);
  const cut = storage(USER, [['A', lpwstr('x')]]);
  cut.writeUInt32LE(4000, 24); // value size beyond its storage
  assert.match(propertyStore(cut).limits[0], /property value at offset 24 damaged/);
});

test('OLE property sets: every property named, strings in their code page, dictionary, editing time, security, version', () => {
  const sum = propertySet([{ fmt: SUMMARY, props: [
    [1, tv(2, u16(1252))], [2, tv(30, cpstr(Buffer.from('Quarterly Report')))], [4, tv(30, cpstr(Buffer.from('J\xfcrgen', 'latin1')))],
    [8, tv(30, cpstr(Buffer.from('admin')))], [10, tv(64, u64(50_250_000_000n))], [12, tv(64, u64(ft('2024-01-02T03:04:05Z')))], [13, tv(64, u64(0))],
    [14, i4(12)], [18, tv(30, cpstr(Buffer.from('Microsoft Office Word')))], [19, i4(5)], [42, tv(0x55, u32(0))], [99, i4(7)], [17, tv(71, cat(u32(8), u32(0xffffffff), u32(3)))],
  ] }]);
  const r = propertySetStream(sum);
  assert.deepEqual(r.sections[0], { format_id: SUMMARY, code_page: 1252, properties: { title: 'Quarterly Report', author: 'Jürgen', last_author: 'admin', edit_time: '1:23:45', created: '2024-01-02T03:04:05.0000000Z', pages: 12, application: 'Microsoft Office Word', security: 'password protected, read-only enforced', 'property 99': 7, thumbnail: '4 bytes of clipboard data (format Windows 3)', 'property 42': { type: 'VT_0x55', raw: '00000000', not_decoded: 'type VT_0x55 not decoded' } } });
  assert.deepEqual(r.limits, [`1 property value of section ${SUMMARY} of a type not decoded or damaged: given raw (hex)`]);
  // DocumentSummaryInformation in Windows-1251, with the user-defined section in Unicode and its dictionary
  const dict = cat(u32(2), u32(2), u32(7), pad4(Buffer.from('Client\0', 'utf16le')), u32(3), u32(9), pad4(Buffer.from('Approved\0', 'utf16le')));
  const doc = propertySet([
    { fmt: DOC, props: [[1, tv(2, u16(1251))], [15, tv(30, cpstr(cp1251('Рога и копыта')))], [23, i4(0x100000)], [13, tv(0x101e, cat(u32(2), cpstr(Buffer.from('Sheet1')), cpstr(cp1251('Лист2'))))], [12, tv(0x100c, cat(u32(2), tv(30, cpstr(Buffer.from('Worksheets'))), i4(2)))]] },
    { fmt: USER, props: [[1, tv(2, u16(1200))], [0, dict], [2, lpwstr('ACME')], [3, tv(11, u16(0xffff))], [0x80000000, tv(19, u32(0x419))]] },
  ]);
  const d = propertySetStream(doc);
  assert.deepEqual(d.sections.map((s) => s.properties), [
    { company: 'Рога и копыта', app_version: '16.0000', titles_of_parts: ['Sheet1', 'Лист2'], heading_pairs: ['Worksheets', 2] },
    { Client: 'ACME', Approved: true, locale: '0x0419' },
  ]);
  assert.deepEqual(d.sections.map((s) => s.code_page), [1251, 1200]);
  assert.deepEqual(d.limits, []);
  // Damaged: a section past the end, properties past their section, an unknown code page
  const cutSet = Buffer.from(sum.subarray(0, 60));
  assert.ok(propertySetStream(cutSet).limits.some((l) => /announces \d+ bytes, \d+ in the stream/.test(l)));
  const odd = propertySetStream(propertySet([{ fmt: SUMMARY, props: [[1, tv(2, u16(777))], [2, tv(30, cpstr(Buffer.from('x')))]] }]));
  assert.deepEqual([odd.sections[0].properties.title, odd.limits], ['x', ['code page 777 not known: its strings read as Windows-1252']]);
  assert.throws(() => propertySetStream(Buffer.alloc(40)), /OLE property set expected/);
});

test('OLE document through ole: document properties, custom ones, embedded objects kept apart', async () => {
  const C5 = String.fromCharCode(5);
  const sum = propertySet([{ fmt: SUMMARY, props: [[1, tv(2, u16(1252))], [2, tv(30, cpstr(Buffer.from('Plan')))], [4, tv(30, cpstr(Buffer.from('Alice')))]] }]);
  const doc = propertySet([{ fmt: DOC, props: [[1, tv(2, u16(1252))], [15, tv(30, cpstr(Buffer.from('ACME')))]] }, { fmt: USER, props: [[1, tv(2, u16(1252))], [0, cat(u32(1), u32(2), u32(5), Buffer.from('Team\0'))], [2, tv(30, cpstr(Buffer.from('Blue')))]] }]);
  const emb = propertySet([{ fmt: SUMMARY, props: [[1, tv(2, u16(1252))], [4, tv(30, cpstr(Buffer.from('Mallory')))]] }]);
  const f = put('plan.doc', cfb({ [`${C5}SummaryInformation`]: sum, [`${C5}DocumentSummaryInformation`]: doc, WordDocument: Buffer.alloc(64), [`ObjectPool/_1001/${C5}SummaryInformation`]: emb }));
  const r = await call('ole', { target: f });
  assert.equal(r.data.format, 'OLE2');
  assert.deepEqual(r.data.properties, { title: 'Plan', author: 'Alice', code_page: 1252, company: 'ACME', custom: { Team: 'Blue' }, embedded_objects: [{ storage: 'ObjectPool/_1001', author: 'Mallory', code_page: 1252 }] });
  assert.deepEqual(r.limits ?? [], []);
});

test('Office Open XML properties: core, extended and custom parts, through ole; a non-OLE .bin part is named', async () => {
  const core = '<?xml version="1.0"?><cp:coreProperties xmlns:cp="x" xmlns:dc="y" xmlns:dcterms="z"><dc:title>Budget</dc:title><dc:creator>Alice</dc:creator><cp:lastModifiedBy>Bob</cp:lastModifiedBy><cp:revision>4</cp:revision><dcterms:created>2024-01-02T03:04:05Z</dcterms:created><dcterms:modified>2024-02-03T04:05:06Z</dcterms:modified><dc:description></dc:description><cp:extra>kept</cp:extra></cp:coreProperties>';
  const app = '<Properties><Application>Microsoft Excel</Application><TotalTime>125</TotalTime><Company>ACME &amp; Co</Company><AppVersion>16.0300</AppVersion><DocSecurity>0</DocSecurity><ScaleCrop>false</ScaleCrop><HeadingPairs><vt:vector size="2" baseType="variant"><vt:variant><vt:lpstr>Worksheets</vt:lpstr></vt:variant><vt:variant><vt:i4>2</vt:i4></vt:variant></vt:vector></HeadingPairs><TitlesOfParts><vt:vector size="2" baseType="lpstr"><vt:lpstr>Q1</vt:lpstr><vt:lpstr>Q2</vt:lpstr></vt:vector></TitlesOfParts><Odd>1</Odd></Properties>';
  const custom = '<Properties><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="Department"><vt:lpwstr>Finance</vt:lpwstr></property><property pid="3" name="Reviewed"><vt:bool>true</vt:bool></property><property pid="4" name="Budget"><vt:i4>1500</vt:i4></property></Properties>';
  const p = ooxmlProperties(core, app, custom);
  assert.deepEqual(p.properties, { title: 'Budget', author: 'Alice', last_author: 'Bob', revision: '4', created: '2024-01-02T03:04:05Z', last_saved: '2024-02-03T04:05:06Z', application: 'Microsoft Excel', edit_time: '2:05:00', company: 'ACME & Co', app_version: '16.0300', security: 0, scale_crop: false, heading_pairs: ['Worksheets', 2], titles_of_parts: ['Q1', 'Q2'], custom: { Department: 'Finance', Reviewed: true, Budget: 1500 }, other: { 'cp:extra': 'kept', Odd: 1 } });
  assert.deepEqual(p.limits, []);
  assert.deepEqual(ooxmlProperties(), { properties: {}, limits: [] });
  const f = put('budget.xlsx', zip({ '[Content_Types].xml': '<Types/>', 'docProps/core.xml': core, 'docProps/app.xml': app, 'docProps/custom.xml': custom, 'xl/workbook.xml': '<workbook/>', 'xl/printerSettings/printerSettings1.bin': Buffer.from('DEVMODE bytes') }));
  const r = await call('ole', { target: f });
  assert.equal(r.data.format, 'OOXML');
  assert.equal(r.data.properties.author, 'Alice');
  assert.deepEqual(r.data.properties.custom, { Department: 'Finance', Reviewed: true, Budget: 1500 });
  assert.deepEqual(r.limits, ['1 part named like a compound file but not one (printer settings, for example): xl/printerSettings/printerSettings1.bin']);
});
