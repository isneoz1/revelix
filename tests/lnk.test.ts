// Windows shortcuts (MS-SHLLINK): header, ID list shell items (file entries with their 0xbeef0004 extension block,
// delegate, URI, control panel), link information in Unicode (local volume and network share), strings, every extra
// data block; what is damaged, cut or read with an assumed code page is said.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseLnk } from '../src/formats/windows.ts';
import { cat, data, guidBytes, lpwstr, put, storage, u16, u32, u64 } from './helpers.ts';

/** FAT date and time (date first, two-second steps), as shell items keep them. */
const fat = (y: number, mo: number, d: number, h: number, mi: number, s: number) => cat(u16(((y - 1980) << 9) | (mo << 5) | d), u16((h << 11) | (mi << 5) | (s >> 1)));
const FT = (iso: string, frac = 0n) => (BigInt(Date.parse(iso)) + 11_644_473_600_000n) * 10_000n + frac;
/** Writes the length of `b` at its start (16 or 32 bits). */
const sized = (b: Buffer, w: 2 | 4 = 2) => { if (w === 2) b.writeUInt16LE(b.length, 0); else b.writeUInt32LE(b.length, 0); return b; };
const gtext = (b: Buffer) => { const h = b.toString('hex'); return `${h.slice(6, 8)}${h.slice(4, 6)}${h.slice(2, 4)}${h.slice(0, 2)}-${h.slice(10, 12)}${h.slice(8, 10)}-${h.slice(14, 16)}${h.slice(12, 14)}-${h.slice(16, 20)}-${h.slice(20)}`.toUpperCase(); };

interface Entry { long: string; cre: Buffer; acc: Buffer; mft?: [number, number]; localized?: string }
/** File entry extension block (0xbeef0004), version 9 (Windows 8.1 and later), at offset `at` of its item. */
function beef4(o: Entry, at: number): Buffer {
  const long = Buffer.from(`${o.long}\0`, 'utf16le'), loc = o.localized ? Buffer.from(`${o.localized}\0`, 'utf16le') : Buffer.alloc(0);
  const ref = o.mft ? (BigInt(o.mft[1]) << 48n) | BigInt(o.mft[0]) : 0n;
  return sized(cat(u16(0), u16(9), u32(0xbeef0004), o.cre, o.acc, u16(46), u16(0), u64(ref), Buffer.alloc(8), u16(loc.length ? 46 + long.length : 0), Buffer.alloc(8), long, loc, u16(at)));
}
/** The fixed part of a file entry (class, size, modification time, attributes, 8-bit primary name padded to 16 bits). */
const entryHead = (cls: number, size: number, mod: Buffer, short: string) => { const nm = Buffer.from(`${short}\0`, 'latin1'); return cat([cls, 0], u32(size), mod, u16(cls & 1 ? 0x10 : 0x20), nm.length % 2 ? cat(nm, [0]) : nm); };
/** File entry shell item: class 0x31 (directory) or 0x32 (file). */
const fileItem = (cls: number, short: string, size: number, mod: Buffer, e: Entry) => { const h = entryHead(cls, size, mod, short); return sized(cat(u16(0), h, beef4(e, 2 + h.length))); };

const MYCOMPUTER = '20D04FE0-3AEA-1069-A2D8-08002B30309D', VOL = '7E1D5E0A-4C8D-4F11-9C1B-2E8C5A6F0D11', DOCS = 'FDD39AD0-238F-46AF-ADB4-6C85480369C7';
const DELEGATE = '5E591A74-DF96-48D3-8D67-1733BCEE28BA', FOLDER = '04731B67-D933-450A-90E6-4ACD2E9408FE', CPL = '26EE0668-A00A-44D7-9371-BEB064C98683', CPLITEM = 'BB06C0E4-D293-4F75-8A90-CB05B6477EEE';
function header(flags: number, o: { size?: number; icon?: number; show?: number; hotkey?: number; times?: bigint[] } = {}): Buffer {
  const h = Buffer.alloc(76);
  h.writeUInt32LE(0x4c, 0); Buffer.from('0114020000000000c000000000000046', 'hex').copy(h, 4); h.writeUInt32LE(flags, 20); h.writeUInt32LE(0x20, 24);
  (o.times ?? [0n, 0n, 0n]).forEach((t, i) => h.writeBigUInt64LE(t, 28 + i * 8));
  h.writeUInt32LE(o.size ?? 0, 52); h.writeInt32LE(o.icon ?? 0, 56); h.writeUInt32LE(o.show ?? 1, 60); h.writeUInt16LE(o.hotkey ?? 0, 64);
  return h;
}
const block = (sig: number, body: Buffer) => cat(u32(8 + body.length), u32(sig), body);
/** Body of an environment, Darwin or icon environment block: the 8-bit string (260 bytes), then the Unicode one (520 bytes). */
const envBody = (s: string) => { const b = Buffer.alloc(780); b.write(s, 0, 'latin1'); b.write(s, 260, 'utf16le'); return b; };
const ustr = (s: string) => cat(u16(s.length), Buffer.from(s, 'utf16le'));
/** Version 1 UUID made at FILETIME `t` by the network card `mac`. */
function uuidV1(t: bigint, mac: string): Buffer {
  const u = t + 5_748_192_000_000_000n, b = Buffer.alloc(16);
  b.writeUInt32LE(Number(u & 0xffffffffn), 0); b.writeUInt16LE(Number((u >> 32n) & 0xffffn), 4); b.writeUInt16LE(Number((u >> 48n) & 0xfffn) | 0x1000, 6);
  b[8] = 0x9a; b[9] = 0x3c; Buffer.from(mac.replace(/:/g, ''), 'hex').copy(b, 10);
  return b;
}

// A shortcut to C:\Program Files\Résumé été.docx using every part of the format
const DIR: Entry = { long: 'Program Files', cre: fat(2019, 12, 7, 9, 3, 44), acc: fat(2024, 3, 5, 14, 30, 20), mft: [1234, 5], localized: '@shell32.dll,-21781' };
const FILE: Entry = { long: 'Résumé été.docx', cre: fat(2024, 1, 2, 3, 4, 6), acc: fat(2024, 3, 6, 0, 0, 0), mft: [98765, 3] };
const idList = cat(cat(u16(20), [0x1f, 0x50], guidBytes(MYCOMPUTER)), cat(u16(25), [0x2f], Buffer.from('C:\\'.padEnd(22, '\0'), 'latin1')),
  fileItem(0x31, 'PROGRA~1', 0, fat(2023, 6, 1, 8, 0, 0), DIR), fileItem(0x32, 'RSUMT~1.DOC', 123456, fat(2024, 3, 5, 14, 30, 20), FILE), u16(0));
function localInfo(ansi: string, uni: string, label: string): Buffer {
  const vol = sized(cat(u32(0), u32(3), u32(0x1234abcd), u32(0x14), u32(0x14), Buffer.from(`${label}\0`, 'utf16le')), 4);
  const a = Buffer.from(`${ansi}\0`, 'latin1'), w = Buffer.from(`${uni}\0`, 'utf16le'), vo = 0x24, bo = vo + vol.length, so = bo + a.length, bu = so + 1, su = bu + w.length;
  return sized(cat(u32(0), u32(0x24), u32(1), u32(vo), u32(bo), u32(0), u32(so), u32(bu), u32(su), vol, a, [0], w, u16(0)), 4);
}
const con = Buffer.alloc(0xcc - 8);
con.writeInt16LE(120, 4); con.writeInt16LE(9001, 6); con.writeInt16LE(120, 8); con.writeInt16LE(30, 10); con.writeUInt32LE(16 << 16, 24); con.write('Consolas', 36, 'utf16le');
con.writeUInt32LE(1, 104); con.writeUInt32LE(1, 108); con.writeUInt32LE(50, 120);
const droid = uuidV1(FT('2023-05-04T10:20:30Z', 1234567n), '00:0c:29:ab:cd:ef'), tr = Buffer.alloc(0x58);
tr.writeUInt32LE(0x58, 0); tr.write('desktop-01', 8, 'latin1'); guidBytes(VOL).copy(tr, 24); droid.copy(tr, 40); guidBytes(VOL).copy(tr, 56); droid.copy(tr, 72);
const uri = sized(cat(u16(0), [0x61, 0x80], u16(0), u16(0), Buffer.from('https://example.org/a?b=1\0', 'utf16le')));
const inner = cat(u16(0), entryHead(0x32, 2048, fat(2024, 2, 29, 23, 59, 58), 'REPORT~1.PDF')); inner.writeUInt16LE(inner.length - 2, 0);
const REPORT: Entry = { long: 'Report 2024.pdf', cre: fat(2024, 2, 1, 12, 0, 0), acc: fat(2024, 3, 1, 12, 0, 0), mft: [777, 2] };
const delegate = sized(cat(u16(0), [0x74, 0], u16(4 + inner.length), 'CFSF', inner, guidBytes(DELEGATE), guidBytes(FOLDER), beef4(REPORT, 10 + inner.length + 32)));
const vista = cat(uri, delegate, cat(u16(20), [0x1f, 0x80], guidBytes(CPL)), cat(u16(30), [0x71, 0], Buffer.alloc(10), guidBytes(CPLITEM)), cat(u16(8), [0x01, 0], Buffer.alloc(4)), u16(0));
const MAIN = cat(
  header(0xff | 0x2000 | 0x80000, { size: 123456, icon: 3, show: 3, hotkey: 0x0646, times: [FT('2024-01-02T03:04:06Z'), FT('2024-03-06T00:00:00Z'), FT('2024-03-05T14:30:20Z')] }),
  u16(idList.length), idList, localInfo('C:\\Program Files\\R?sum? ?t?.docx', 'C:\\Program Files\\Résumé été.docx', 'Données'),
  ustr('Quarterly résumé'), ustr('..\\Résumé été.docx'), ustr('C:\\Program Files'), ustr('/p "x"'), ustr('%SystemRoot%\\system32\\imageres.dll'),
  block(0xa0000001, envBody('%USERPROFILE%\\Documents\\a.docx')), block(0xa0000002, con), block(0xa0000003, tr), block(0xa0000004, u32(850)), block(0xa0000005, cat(u32(0x26), u32(0x7b))),
  block(0xa0000006, envBody('AppID>Feature')), block(0xa0000007, envBody('%SystemRoot%\\system32\\imageres.dll')), block(0xa0000008, Buffer.from('WinXPSp3'.padEnd(64, '\0'), 'utf16le')),
  block(0xa0000009, cat(storage('B9B4B3FC-2B51-4A42-B5D8-324146AFCF25', [[2, lpwstr('C:\\Program Files\\Résumé été.docx')]]), u32(0))), block(0xa000000b, cat(guidBytes(DOCS), u32(0x10))),
  block(0xa000000c, vista), block(0xa00000ff, u32(1)), block(0xa0000002, u32(0)), u32(0), 'xyz',
);

test('shortcut: header, ID list with file entries (long and short names, times, NTFS references), Unicode link information, strings, every extra block', () => {
  const r = parseLnk(MAIN), dt = '2024-03-05T14:30:20Z';
  assert.deepEqual(r, {
    creation: '2024-01-02T03:04:06.0000000Z', access: '2024-03-06T00:00:00.0000000Z', modification: '2024-03-05T14:30:20.0000000Z', target_size: 123456, attributes: '0x20', window: 'maximized',
    flags: ['RunAsUser', 'EnableTargetMetadata'], icon_index: 3, hotkey: 'Ctrl+Alt+F',
    id_list: [
      { kind: 'root folder', name: `{${MYCOMPUTER}}` }, { kind: 'volume', name: 'C:\\' },
      { kind: 'directory', name: 'Program Files', short_name: 'PROGRA~1', size: 0, modified: '2023-06-01T08:00:00Z', attributes: '0x10', created: '2019-12-07T09:03:44Z', accessed: dt, mft_entry: 1234, mft_sequence: 5, localized_name: '@shell32.dll,-21781' },
      { kind: 'file', name: 'Résumé été.docx', short_name: 'RSUMT~1.DOC', size: 123456, modified: dt, attributes: '0x20', created: '2024-01-02T03:04:06Z', accessed: '2024-03-06T00:00:00Z', mft_entry: 98765, mft_sequence: 3 },
    ],
    id_list_path: 'C:\\Program Files\\Résumé été.docx',
    volume: { type: 'fixed', serial: '1234ABCD', label: 'Données' }, path: 'C:\\Program Files\\Résumé été.docx',
    description: 'Quarterly résumé', relative_path: '..\\Résumé été.docx', working_directory: 'C:\\Program Files', arguments: '/p "x"', icon: '%SystemRoot%\\system32\\imageres.dll',
    blocks: ['0xa00000ff'], variables: '%USERPROFILE%\\Documents\\a.docx',
    console: { screen_buffer: '120x9001', window: '120x30', font: 'Consolas', font_size: 16, full_screen: true, quick_edit: true, insert_mode: false, history_buffer: 50 },
    tracker: { machine: 'desktop-01', volume: VOL, file: gtext(droid), birth_volume: VOL, birth_file: gtext(droid), file_time: '2023-05-04T10:20:30.1234567Z', mac_address: '00:0c:29:ab:cd:ef' },
    code_page: 850, special_folder: { id: 38, offset: 123 }, darwin: 'AppID>Feature', icon_environment: '%SystemRoot%\\system32\\imageres.dll', shim_layer: 'WinXPSp3',
    properties: { 'System.Link.TargetParsingPath': 'C:\\Program Files\\Résumé été.docx' }, known_folder: { id: `{${DOCS}}`, offset: 16 },
    vista_id_list: [
      { kind: 'URI', name: 'https://example.org/a?b=1' },
      { kind: 'file', name: 'Report 2024.pdf', short_name: 'REPORT~1.PDF', size: 2048, modified: '2024-02-29T23:59:58Z', attributes: '0x20', created: '2024-02-01T12:00:00Z', accessed: '2024-03-01T12:00:00Z', mft_entry: 777, mft_sequence: 2, delegate_folder: `{${FOLDER}}` },
      { kind: 'root folder', name: `{${CPL}}` }, { kind: 'control panel item', name: `{${CPLITEM}}` }, { kind: 'shell item of class 0x1 (not decoded)', name: '[0x1]', size: 8 },
    ],
    data_after_end: 3, damaged: ['extra block 0xa0000002 shorter than its layout (12 bytes): not read'],
  });
});

test('shortcut: network share in Unicode, 8-bit strings read as Windows-1252 and said, damaged ID list and cut string said', async () => {
  const netA = Buffer.from('\\\\SERVER\\Share\0', 'latin1'), devA = Buffer.from('Z:\0', 'latin1'), netU = Buffer.from('\\\\SERVER\\Share\0', 'utf16le'), devU = Buffer.from('Z:\0', 'utf16le');
  const cnrl = sized(cat(u32(0), u32(3), u32(0x1c), u32(0x1c + netA.length), u32(0x20000), u32(0x1c + netA.length + devA.length), u32(0x1c + netA.length + devA.length + netU.length), netA, devA, netU, devU), 4);
  const sa = Buffer.from('Docs\\x.txt\0', 'latin1'), su = Buffer.from('Docs\\été.txt\0', 'utf16le'), co = 0x24, so = co + cnrl.length;
  const li = sized(cat(u32(0), u32(0x24), u32(2), u32(0), u32(0), u32(co), u32(so), u32(0), u32(so + sa.length), cnrl, sa, su), 4);
  const ids = cat(u16(20), [0x1f, 0x50], guidBytes(MYCOMPUTER), u16(40), [0x31], Buffer.alloc(5));
  const b = cat(header(1 | 2 | 4 | 8, { show: 7 }), u16(ids.length), ids, li, u16(10), Buffer.from('Caf\xe9 cr\xe8me', 'latin1'), u16(50), 'abc');
  assert.deepEqual(parseLnk(b), {
    creation: '', access: '', modification: '', target_size: 0, attributes: '0x20', window: 'minimized',
    id_list: [{ kind: 'root folder', name: `{${MYCOMPUTER}}` }], network: '\\\\SERVER\\Share', network_device: 'Z:', path: '\\\\SERVER\\Share\\Docs\\été.txt',
    description: 'Café crème', relative_path: 'abc', blocks: [],
    ansi_text: 'read as Windows-1252: the shortcut does not record the code page of its 8-bit strings, and some hold non-ASCII bytes',
    damaged: ['shell item at offset 98 damaged (size 40): the rest of the ID list is not read', `string at offset ${b.length - 5} cut by the end of the file: 50 characters announced, 3 present`],
  });
  // Windows-1252, not Latin-1: 0x80 is the euro sign
  assert.equal(parseLnk(cat(header(4), u16(3), [0x80, 0x31, 0x30], u32(0))).description, '€10');
  assert.throws(() => parseLnk(Buffer.alloc(80)), /Windows shortcut expected/);
  // Through windows_artifact: the same reading
  assert.equal((await data('windows_artifact', { target: put('report.lnk', MAIN) })).tracker.mac_address, '00:0c:29:ab:cd:ef');
});
