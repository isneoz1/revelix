// Windows property values. MS-OLEPS: typed values and the property sets of OLE documents (SummaryInformation,
// DocumentSummaryInformation with its user-defined section and dictionary). MS-PROPSTORE: serialized property stores
// (the property store block of shortcuts, DestListPropertyStore of jump lists). Office Open XML document properties
// (docProps/core.xml, app.xml, custom.xml) are given the same names as the OLE ones. Common Windows property keys are
// named (Windows property system, propkey.h); any other is given as “{format id} id”, its value still decoded. A value
// whose type is not decoded, or that is damaged, is given raw and counted.
import { Bin, filetime } from '../util/bin.ts';
import { plural } from '../util/cut.ts';
import { parseXml, type XNode } from '../util/xml.ts';

/** Canonical names of common property keys: format id → property id → name (Windows SDK propkey.h). */
export const PROPERTY_KEYS: Record<string, Record<number, string>> = {
  'B725F130-47EF-101A-A5F1-02608C9EEBAC': { 2: 'System.ItemFolderNameDisplay', 4: 'System.ItemTypeText', 10: 'System.ItemNameDisplay', 12: 'System.Size', 13: 'System.FileAttributes', 14: 'System.DateModified', 15: 'System.DateCreated', 16: 'System.DateAccessed', 18: 'System.FileAllocationSize', 21: 'System.FileFRN', 23: 'System.ItemNameSortOverride', 24: 'System.ItemNameDisplayWithoutExtension', 25: 'System.FolderNameDisplay' },
  '28636AA6-953D-11D2-B5D6-00C04FD918D0': { 0: 'System.FindData', 5: 'System.ComputerName', 8: 'System.ItemPathDisplayNarrow', 9: 'System.PerceivedType', 11: 'System.ItemType', 12: 'System.FileCount', 14: 'System.TotalFileSize', 24: 'System.ParsingName', 25: 'System.SFGAOFlags', 29: 'System.ContainedItems', 30: 'System.ParsingPath', 33: 'System.IsSendToTarget', 37: 'System.ItemSubType' },
  'E3E0584C-B788-4A5A-BB20-7F5A44C9ACDD': { 6: 'System.ItemFolderPathDisplay', 7: 'System.ItemPathDisplay' },
  'F29F85E0-4FF9-1068-AB91-08002B27B3D9': { 2: 'System.Title', 3: 'System.Subject', 4: 'System.Author', 5: 'System.Keywords', 6: 'System.Comment', 7: 'System.Document.Template', 8: 'System.Document.LastAuthor', 9: 'System.Document.RevisionNumber', 10: 'System.Document.TotalEditingTime', 11: 'System.Document.DatePrinted', 12: 'System.Document.DateCreated', 13: 'System.Document.DateSaved', 14: 'System.Document.PageCount', 15: 'System.Document.WordCount', 16: 'System.Document.CharacterCount', 17: 'System.Thumbnail', 18: 'System.ApplicationName', 19: 'System.Document.Security', 27: 'System.ThumbnailStream' },
  'D5CDD502-2E9C-101B-9397-08002B2CF9AE': { 2: 'System.Category', 3: 'System.Document.PresentationFormat', 4: 'System.Document.ByteCount', 5: 'System.Document.LineCount', 6: 'System.Document.ParagraphCount', 7: 'System.Document.SlideCount', 8: 'System.Document.NoteCount', 9: 'System.Document.HiddenSlideCount', 10: 'System.Document.MultimediaClipCount', 14: 'System.Document.Manager', 15: 'System.Company', 26: 'System.ContentType', 27: 'System.ContentStatus', 28: 'System.Language', 29: 'System.Document.Version' },
  '446D16B1-8DAD-4870-A748-402EA43D788C': { 100: 'System.ThumbnailCacheId', 104: 'System.VolumeId' },
  '9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3': { 2: 'System.AppUserModel.RelaunchCommand', 3: 'System.AppUserModel.RelaunchIconResource', 4: 'System.AppUserModel.RelaunchDisplayNameResource', 5: 'System.AppUserModel.ID', 6: 'System.AppUserModel.IsDestListSeparator', 8: 'System.AppUserModel.ExcludeFromShowInNewInstall', 9: 'System.AppUserModel.PreventPinning', 11: 'System.AppUserModel.IsDualMode', 12: 'System.AppUserModel.StartPinOption', 26: 'System.AppUserModel.ToastActivatorCLSID', 31: 'System.AppUserModel.VisualElementsManifestHintPath', 37: 'System.AppUserModel.UninstallCommand', 38: 'System.AppUserModel.SettingsCommand' },
  'B9B4B3FC-2B51-4A42-B5D8-324146AFCF25': { 2: 'System.Link.TargetParsingPath', 3: 'System.Link.Status', 5: 'System.Link.Comment', 8: 'System.Link.TargetSFGAOFlags' },
  '436F2667-14E2-4FEB-B30A-146C53B5B674': { 100: 'System.Link.Arguments' },
  '5CBF2787-48CF-4208-B90E-EE5E5D420294': { 2: 'System.Link.TargetUrl', 7: 'System.History.VisitCount', 21: 'System.Link.Description', 23: 'System.Link.DateVisited' },
  '7A7D76F4-B630-4BD7-95FF-37CC51A975C9': { 2: 'System.Link.TargetExtension' },
  '8A2F99F9-3C37-465D-A8D7-69777A246D0C': { 2: 'System.Link.FeedItemLocalId', 5: 'System.Link.TargetUrlHostName', 6: 'System.Link.TargetUrlPath' },
  'D6942081-D53B-443D-AD47-5E059D9CD27A': { 3: 'System.Link.TargetSFGAOFlagsStrings' },
  'E4F10A3C-49E6-405D-8288-A23BD4EEAA6C': { 100: 'System.FileExtension' },
  'DABD30ED-0043-4789-A7F8-D013A4736622': { 100: 'System.ItemFolderPathDisplayNarrow' },
  '41CF5AE0-F75A-4806-BD87-59C7D9248EB9': { 100: 'System.FileName' },
  '0CEF7D53-FA64-11D1-A203-0000F81FEDEE': { 3: 'System.FileDescription', 4: 'System.FileVersion', 6: 'System.OriginalFileName', 7: 'System.Software.ProductName' },
  '9B174B34-40FF-11D2-A27E-00C04FC30871': { 4: 'System.FileOwner' },
  '1E3EE840-BC2B-476C-8237-2ACD1A839B22': { 3: 'System.Kind' },
  'F7DB74B4-4287-4103-AFBA-F1B13DCD75CF': { 100: 'System.ItemDate' },
  '49691C90-7E17-101A-A91C-08002B2ECDA9': { 9: 'System.ItemUrl' },
  '668CDFA5-7A1B-4323-AE4B-E527393A1D81': { 100: 'System.SourceItem' },
  '14B81DA1-0135-4D31-96D9-6CBFC9671A99': { 18258: 'System.DateImported' },
  '64440492-4C8B-11D1-8B70-080036B11A03': { 11: 'System.Copyright' },
  'FCEFF153-E839-4CF3-A9E7-EA22832094B8': { 101: 'System.FolderKind', 108: 'System.StorageProviderId', 110: 'System.StorageProviderStatus', 112: 'System.StorageProviderFileRemoteUri', 131: 'System.ContentUri', 132: 'System.ContentId' },
  '9B174B35-40FF-11D2-A27E-00C04FC30871': { 4: 'System.Volume.FileSystem', 10: 'System.Volume.IsRoot' },
  '149C0B69-2C2D-48FC-808F-D318D78C4636': { 2: 'System.Volume.IsMappedDrive' },
};
const NAMED = 'D5CDD505-2E9C-101B-9397-08002B2CF9AE', SPS = 0x53505331;

const VT: Record<number, string> = { 0: 'EMPTY', 1: 'NULL', 2: 'I2', 3: 'I4', 4: 'R4', 5: 'R8', 6: 'CY', 7: 'DATE', 8: 'BSTR', 10: 'ERROR', 11: 'BOOL', 12: 'VARIANT', 14: 'DECIMAL', 16: 'I1', 17: 'UI1', 18: 'UI2', 19: 'UI4', 20: 'I8', 21: 'UI8', 22: 'INT', 23: 'UINT', 30: 'LPSTR', 31: 'LPWSTR', 64: 'FILETIME', 65: 'BLOB', 66: 'STREAM', 67: 'STORAGE', 68: 'STREAMED_OBJECT', 69: 'STORED_OBJECT', 70: 'BLOB_OBJECT', 71: 'CF', 72: 'CLSID', 73: 'VERSIONED_STREAM' };
/** Name of a property type: VT_LPWSTR, VT_VECTOR|VT_VARIANT…. */
export const vtName = (t: number): string => `${t & 0x1000 ? 'VT_VECTOR|' : t & 0x2000 ? 'VT_ARRAY|' : ''}VT_${VT[t & 0xfff] ?? `0x${(t & 0xfff).toString(16)}`}`;

/** Code page of the 8-bit strings (1200: UTF-16LE); `unknown` is set when a code page had to be replaced by Windows-1252. */
export interface PropCtx { cp: number; unknown?: number }
const CP: Record<number, string> = { 874: 'windows-874', 932: 'shift_jis', 936: 'gbk', 949: 'euc-kr', 950: 'big5', 866: 'ibm866', 10000: 'macintosh', 20866: 'koi8-r', 21866: 'koi8-u', 51932: 'euc-jp', 54936: 'gb18030', 65001: 'utf-8' };
const cpLabel = (cp: number): string | undefined => CP[cp] ?? (cp >= 1250 && cp <= 1258 ? `windows-${cp}` : cp >= 28591 && cp <= 28605 ? `iso-8859-${cp - 28590}` : undefined);
/** Text of a string value in the code page of its property set, up to its terminating NUL. */
function text(d: Buffer, cx: PropCtx): string {
  let s: string;
  if (cx.cp === 1200) s = d.toString('utf16le');
  else {
    const l = cpLabel(cx.cp);
    try { s = new TextDecoder(l ?? 'windows-1252').decode(d); if (!l) cx.unknown = cx.cp; } catch { s = new TextDecoder('windows-1252').decode(d); cx.unknown = cx.cp; }
  }
  const z = s.indexOf('\0');
  return z < 0 ? s : s.slice(0, z);
}
const pad4 = (n: number) => (n + 3) & ~3;
const big = (v: bigint): number | string => (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString());
const rawHex = (d: Buffer): string => (d.length > 64 ? `${d.toString('hex', 0, 64)}… (${plural(d.length, 'byte')})` : d.toString('hex'));
/** OLE automation date: days since 1899-12-30, the fraction always the time of day (also before 1899). */
function oleDate(v: number): string | number {
  if (!Number.isFinite(v) || v < -657434 || v > 2958466) return v;
  const day = Math.trunc(v), ms = (day - 25569) * 864e5 + Math.round(Math.abs(v - day) * 864e5);
  return new Date(ms).toISOString();
}
/** DECIMAL (MS-OLEPS 2.4): 96-bit integer, scale and sign, as exact text. */
function decimal(b: Buffer, p: number): string {
  const m = (BigInt(b.readUInt32LE(p + 4)) << 64n) | b.readBigUInt64LE(p + 8), s = Math.min(b[p + 2], 28), t = m.toString().padStart(s + 1, '0');
  return `${b[p + 3] & 0x80 ? '-' : ''}${s ? `${t.slice(0, -s)}.${t.slice(-s)}` : t}`;
}

/** One value of type `t` at `p` (vector elements are packed, other values padded to four bytes): [value, next offset]. */
function scalar(b: Buffer, p: number, end: number, t: number, cx: PropCtx, packed: boolean): [unknown, number] {
  const need = (n: number) => { if (n < 0 || p + n > end) throw new Error(`${vtName(t)} value runs past its end`); };
  const fixed = (n: number, v: () => unknown): [unknown, number] => { need(n); return [v(), p + (packed ? n : pad4(n))]; };
  const counted = (unit: number, v: (d: Buffer) => unknown): [unknown, number] => { need(4); const n = b.readUInt32LE(p) * unit; need(4 + n); return [v(b.subarray(p + 4, p + 4 + n)), p + 4 + pad4(n)]; };
  switch (t) {
    case 0: case 1: return [null, p];
    case 2: return fixed(2, () => b.readInt16LE(p));
    case 18: return fixed(2, () => b.readUInt16LE(p));
    case 11: return fixed(2, () => b.readUInt16LE(p) !== 0);
    case 16: return fixed(1, () => b.readInt8(p));
    case 17: return fixed(1, () => b[p]);
    case 3: case 22: return fixed(4, () => b.readInt32LE(p));
    case 19: case 23: return fixed(4, () => b.readUInt32LE(p));
    case 10: return fixed(4, () => `0x${b.readUInt32LE(p).toString(16).padStart(8, '0')}`);
    case 4: return fixed(4, () => b.readFloatLE(p));
    case 5: return fixed(8, () => b.readDoubleLE(p));
    case 6: return fixed(8, () => Number(b.readBigInt64LE(p)) / 10000);
    case 7: return fixed(8, () => oleDate(b.readDoubleLE(p)));
    case 20: return fixed(8, () => big(b.readBigInt64LE(p)));
    case 21: return fixed(8, () => big(b.readBigUInt64LE(p)));
    case 64: return fixed(8, () => filetime(b.readBigUInt64LE(p)));
    case 72: return fixed(16, () => new Bin(b).guid(p));
    case 14: need(16); return [decimal(b, p), p + 16];
    case 31: return counted(2, (d) => text(d, { cp: 1200 }));
    case 8: case 30: return counted(1, (d) => text(d, cx));
    case 65: case 70: return counted(1, rawHex);
    case 71: { need(8); const n = b.readUInt32LE(p), f = b.readInt32LE(p + 4); need(4 + n); return [`${plural(Math.max(0, n - 4), 'byte')} of clipboard data (format ${f === -1 && n >= 8 ? `Windows ${b.readUInt32LE(p + 8)}` : f === -2 ? 'Macintosh' : f === -3 ? 'by GUID' : f})`, p + 4 + pad4(n)]; }
    // Values kept in another stream or storage of the file: their name
    case 66: case 67: case 68: case 69: { const [v, q] = scalar(b, p, end, cx.cp === 1200 ? 31 : 30, cx, false); return [`stored in “${v}”`, q]; }
    case 73: { need(16); const [v, q] = scalar(b, p + 16, end, cx.cp === 1200 ? 31 : 30, cx, false); return [`stored in “${v}” (version ${new Bin(b).guid(p)})`, q]; }
  }
  throw new Error(`type ${vtName(t)} not decoded`);
}
/** A value of type `t` (scalar, vector or array) at `p`, not past `end`. */
function valueAt(b: Buffer, p: number, end: number, t: number, cx: PropCtx, depth = 0): [unknown, number] {
  if (depth > 4) throw new Error('values nested too deep');
  if (!(t & 0x3000)) return scalar(b, p, end, t, cx, false);
  let n: number, q: number;
  if (t & 0x1000) { if (p + 4 > end) throw new Error('vector past its end'); n = b.readUInt32LE(p); q = p + 4; }
  else {
    // Array: element type, dimensions (size, lower bound), then the elements of all dimensions in a row
    if (p + 8 > end) throw new Error('array past its end');
    const dims = b.readUInt32LE(p + 4);
    if (dims < 1 || dims > 31 || p + 8 + dims * 8 > end) throw new Error('array with a damaged header');
    n = 1;
    for (let i = 0; i < dims; i++) n *= b.readUInt32LE(p + 8 + i * 8);
    q = p + 8 + dims * 8;
  }
  const et = t & 0xfff;
  if (n > end - q) throw new Error(`${plural(n, 'element')} announced, more than the value holds`);
  const out: unknown[] = [];
  for (let i = 0; i < n; i++) {
    if (et === 12) { if (q + 4 > end) throw new Error('vector element past its end'); const [v, r] = valueAt(b, q + 4, end, b.readUInt16LE(q), cx, depth + 1); out.push(v); q = r; }
    else { const [v, r] = scalar(b, q, end, et, cx, true); out.push(v); q = r; }
  }
  return [out, pad4(q)];
}
/** A typed value (MS-OLEPS TypedPropertyValue: type, padding, value) at `o`, not past `end`. */
export function typedValue(b: Buffer, o: number, end: number, cx: PropCtx): { type: string; value: unknown } {
  if (o + 4 > end) throw new Error('typed value past its end');
  const t = b.readUInt16LE(o);
  return { type: vtName(t), value: valueAt(b, o + 4, end, t, cx)[0] };
}
/** A value that could not be decoded: its type and bytes. */
const undecoded = (b: Buffer, o: number, end: number, why: string) => ({ type: o + 2 <= end ? vtName(b.readUInt16LE(o)) : 'unknown', raw: rawHex(b.subarray(Math.min(o + 4, end), end)), not_decoded: why });
/** Adds `v` under `k`, a key met again getting a number. */
function put(o: Record<string, unknown>, k: string, v: unknown): void { let key = k; for (let i = 2; key in o; i++) key = `${k} (${i})`; o[key] = v; }

/**
 * Serialized property store (MS-PROPSTORE) at `o`: property storages (size, “1SPS”, format id, values) up to a zero
 * size or `end`; a leading store size (DestListPropertyStore) is skipped. Named properties keep their name, the others
 * get the name of their key.
 */
export function propertyStore(b: Buffer, o = 0, end = b.length): { properties: Record<string, unknown>; limits: string[] } {
  const out: Record<string, unknown> = {}, limits: string[] = [], cx: PropCtx = { cp: 1200 };
  if (o + 12 <= end && b.readUInt32LE(o + 4) !== SPS && b.readUInt32LE(o + 8) === SPS) o += 4;
  let p = o, raw = 0;
  while (p + 4 <= end) {
    const size = b.readUInt32LE(p);
    if (size === 0) break;
    if (size < 24 || p + size > end || b.readUInt32LE(p + 4) !== SPS) { limits.push(`property storage at offset ${p - o} damaged: ${plural(end - p, 'byte')} of the store not read`); break; }
    const fmt = new Bin(b).guid(p + 8), stop = p + size;
    for (let q = p + 24; q + 4 <= stop;) {
      const vs = b.readUInt32LE(q);
      if (vs === 0) break;
      if (vs < 9 || q + vs > stop) { limits.push(`property value at offset ${q - o} damaged: the rest of its storage (${plural(stop - q, 'byte')}) not read`); break; }
      let key: string, vo: number;
      if (fmt === NAMED) { const ns = b.readUInt32LE(q + 4); vo = q + 9 + ns; key = vo <= q + vs ? text(b.subarray(q + 9, vo), { cp: 1200 }) || '(no name)' : '(damaged name)'; }
      else { const id = b.readUInt32LE(q + 4); vo = q + 9; key = PROPERTY_KEYS[fmt]?.[id] ?? `{${fmt}} ${id}`; }
      try { put(out, key, typedValue(b, vo, q + vs, cx).value); } catch (e: any) { put(out, key, undecoded(b, vo, q + vs, e.message)); raw++; }
      q += vs;
    }
    p = stop;
  }
  if (raw) limits.push(`${plural(raw, 'property value')} of a type not decoded or damaged: given raw (hex)`);
  return { properties: out, limits };
}

// ---------- OLE property sets ----------
const FMTID_SUMMARY = 'F29F85E0-4FF9-1068-AB91-08002B27B3D9', FMTID_DOC = 'D5CDD502-2E9C-101B-9397-08002B2CF9AE';
/** SummaryInformation (PIDSI_*) and DocumentSummaryInformation (PIDDSI_*) property names (MS-OLEPS, MS-OSHARED). */
const PIDSI: Record<number, string> = { 2: 'title', 3: 'subject', 4: 'author', 5: 'keywords', 6: 'comments', 7: 'template', 8: 'last_author', 9: 'revision', 10: 'edit_time', 11: 'last_printed', 12: 'created', 13: 'last_saved', 14: 'pages', 15: 'words', 16: 'characters', 17: 'thumbnail', 18: 'application', 19: 'security' };
const PIDDSI: Record<number, string> = { 2: 'category', 3: 'presentation_format', 4: 'bytes', 5: 'lines', 6: 'paragraphs', 7: 'slides', 8: 'notes', 9: 'hidden_slides', 10: 'multimedia_clips', 11: 'scale_crop', 12: 'heading_pairs', 13: 'titles_of_parts', 14: 'manager', 15: 'company', 16: 'links_dirty', 17: 'characters_with_spaces', 19: 'shared_document', 20: 'link_base', 21: 'hyperlinks', 22: 'hyperlinks_changed', 23: 'app_version', 24: 'digital_signature', 26: 'content_type', 27: 'content_status', 28: 'language', 29: 'document_version' };
const SECURITY = ['password protected', 'read-only recommended', 'read-only enforced', 'locked for annotations'];
/** Duration kept as a FILETIME (100-ns units), as hours:minutes:seconds. */
const duration = (v: bigint): string => { const s = Number(v / 10_000_000n); return `${Math.floor(s / 3600)}:${String(Math.floor(s / 60) % 60).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`; };

/** Names of a dictionary property (id 0): property id → name. */
function dictionary(b: Buffer, p: number, end: number, cx: PropCtx): Map<number, string> {
  const m = new Map<number, string>(), n = p + 4 <= end ? b.readUInt32LE(p) : 0;
  let q = p + 4;
  for (let i = 0; i < n && q + 8 <= end; i++) {
    const id = b.readUInt32LE(q), len = b.readUInt32LE(q + 4) * (cx.cp === 1200 ? 2 : 1);
    if (q + 8 + len > end) break;
    m.set(id, text(b.subarray(q + 8, q + 8 + len), cx));
    q += 8 + (cx.cp === 1200 ? pad4(len) : len);
  }
  return m;
}

export interface PropertySection { format_id: string; code_page?: number; properties: Record<string, unknown> }
/**
 * An OLE property set stream (MS-OLEPS): each section with its properties named, strings in the code page of their
 * section, dates in ISO 8601, the editing time as a duration.
 */
export function propertySetStream(b: Buffer): { sections: PropertySection[]; limits: string[] } {
  if (b.length < 28 || b.readUInt16LE(0) !== 0xfffe) throw new Error('OLE property set expected (byte order mark 0xFFFE)');
  const n = b.readUInt32LE(24), sections: PropertySection[] = [], limits: string[] = [], bin = new Bin(b);
  for (let i = 0; i < n; i++) {
    const h = 28 + i * 20;
    if (h + 20 > b.length) { limits.push(`${n - i} of ${plural(n, 'property set section')} past the end of the stream: not read`); break; }
    const fmt = bin.guid(h), off = b.readUInt32LE(h + 16);
    if (off + 8 > b.length) { limits.push(`section ${fmt} past the end of the stream: not read`); continue; }
    const size = b.readUInt32LE(off), count = b.readUInt32LE(off + 4), end = Math.min(b.length, off + size);
    if (off + size > b.length) limits.push(`section ${fmt} announces ${plural(size, 'byte')}, ${b.length - off} in the stream`);
    const ids: [number, number][] = [];
    for (let k = 0; k < count; k++) { const e = off + 8 + k * 8; if (e + 8 > end) { limits.push(`${count - k} of ${plural(count, 'property', 'properties')} of section ${fmt} past its end: not read`); break; } ids.push([b.readUInt32LE(e), off + b.readUInt32LE(e + 4)]); }
    const cx: PropCtx = { cp: 1252 }, sec: PropertySection = { format_id: fmt, properties: {} };
    const at = (id: number) => ids.find(([x]) => x === id)?.[1];
    const cpAt = at(1);
    if (cpAt !== undefined) { try { const v = typedValue(b, cpAt, end, cx).value; if (typeof v === 'number') { cx.cp = v & 0xffff; sec.code_page = cx.cp; } } catch { /* said below: read with the default */ } }
    if (sec.code_page === undefined) limits.push(`section ${fmt} without a readable code page: its 8-bit strings read as Windows-1252`);
    const dictAt = at(0), names = dictAt !== undefined ? dictionary(b, dictAt, end, cx) : new Map<number, string>();
    // A value has no size of its own: one not decoded is given up to the next value of its section
    const offs = [...new Set(ids.map(([, p]) => p))].sort((x, y) => x - y), next = new Map(offs.map((x, k) => [x, Math.min(end, offs[k + 1] ?? end)]));
    let raw = 0;
    for (const [id, p] of ids) {
      if (id === 0 || id === 1) continue;
      const name = id === 0x80000000 ? 'locale' : id === 0x80000003 ? 'behavior' : names.get(id) ?? (fmt === FMTID_SUMMARY ? PIDSI[id] : fmt === FMTID_DOC ? PIDDSI[id] : undefined) ?? PROPERTY_KEYS[fmt]?.[id] ?? `property ${id}`;
      if (p + 4 > end) { put(sec.properties, name, { type: 'unknown', raw: '', not_decoded: 'past the end of its section' }); raw++; continue; }
      try {
        const t = b.readUInt16LE(p);
        let v: unknown;
        if (fmt === FMTID_SUMMARY && id === 10 && t === 64 && p + 12 <= end) v = duration(b.readBigUInt64LE(p + 4));
        else v = typedValue(b, p, end, cx).value;
        if (fmt === FMTID_SUMMARY && id === 19 && typeof v === 'number' && v) { const f = v; v = SECURITY.filter((_, k) => (f & (1 << k)) !== 0).join(', ') || f; }
        if (fmt === FMTID_DOC && id === 23 && typeof v === 'number') v = `${v >>> 16}.${String(v & 0xffff).padStart(4, '0')}`;
        if (id === 0x80000000 && typeof v === 'number') v = `0x${v.toString(16).padStart(4, '0')}`;
        if (v === '' || v === null) continue;
        put(sec.properties, name, v);
      } catch (e: any) { put(sec.properties, name, undecoded(b, p, next.get(p) ?? end, e.message)); raw++; }
    }
    if (raw) limits.push(`${plural(raw, 'property value')} of section ${fmt} of a type not decoded or damaged: given raw (hex)`);
    if (cx.unknown !== undefined) limits.push(`code page ${cx.unknown} not known: its strings read as Windows-1252`);
    sections.push(sec);
  }
  return { sections, limits };
}

// ---------- Office Open XML document properties ----------
const CORE: Record<string, string> = { title: 'title', subject: 'subject', creator: 'author', keywords: 'keywords', description: 'comments', lastModifiedBy: 'last_author', revision: 'revision', created: 'created', modified: 'last_saved', lastPrinted: 'last_printed', category: 'category', contentStatus: 'content_status', language: 'language', identifier: 'identifier', version: 'document_version' };
const APP: Record<string, string> = { Template: 'template', TotalTime: 'edit_time', Pages: 'pages', Words: 'words', Characters: 'characters', Application: 'application', DocSecurity: 'security', Lines: 'lines', Paragraphs: 'paragraphs', Slides: 'slides', Notes: 'notes', HiddenSlides: 'hidden_slides', MMClips: 'multimedia_clips', ScaleCrop: 'scale_crop', Manager: 'manager', Company: 'company', LinksUpToDate: 'links_up_to_date', CharactersWithSpaces: 'characters_with_spaces', SharedDoc: 'shared_document', HyperlinkBase: 'link_base', HyperlinksChanged: 'hyperlinks_changed', AppVersion: 'app_version', PresentationFormat: 'presentation_format' };
const local = (n: string) => n.slice(n.indexOf(':') + 1);
const textOf = (n: XNode): string => n.text.trim() || n.children.map(textOf).join(' ').trim();
/** Values of an OOXML variant (vt:lpwstr, vt:i4, vt:bool, vt:filetime, vt:vector…). */
function variant(n: XNode): unknown {
  const t = local(n.name), s = n.text.trim();
  if (t === 'vector' || t === 'array') return n.children.map((c) => (local(c.name) === 'variant' && c.children[0] ? variant(c.children[0]) : variant(c)));
  if (t === 'variant') return n.children[0] ? variant(n.children[0]) : '';
  if (/^(i[1-8]|ui[1-8]|int|uint|r[48]|decimal)$/.test(t) && s !== '' && Number.isFinite(Number(s))) return Number(s);
  if (t === 'bool') return s === 'true' || s === '1';
  return s;
}
/**
 * Properties of an Office Open XML document from its parts docProps/core.xml, app.xml and custom.xml (each optional):
 * the names of the OLE summary properties, the custom ones under “custom”.
 */
export function ooxmlProperties(core?: string, app?: string, custom?: string): { properties: Record<string, unknown>; limits: string[] } {
  const out: Record<string, unknown> = {}, limits: string[] = [], other: Record<string, unknown> = {};
  const root = (xml: string | undefined, part: string): XNode | undefined => { if (xml === undefined) return undefined; try { const r = parseXml(xml); return r.name === '#document' ? undefined : r; } catch (e: any) { limits.push(`docProps/${part}: ${e.message}`); return undefined; } };
  for (const c of root(core, 'core.xml')?.children ?? []) { const k = CORE[local(c.name)], v = textOf(c); if (v === '') continue; if (k) put(out, k, v); else put(other, c.name, v); }
  for (const c of root(app, 'app.xml')?.children ?? []) {
    const ln = local(c.name), k = APP[ln];
    if (ln === 'HeadingPairs' || ln === 'TitlesOfParts') { const v = c.children[0] ? variant(c.children[0]) : []; put(out, ln === 'HeadingPairs' ? 'heading_pairs' : 'titles_of_parts', v); continue; }
    const s = textOf(c);
    if (s === '') continue;
    // Editing time: minutes in app.xml, given as hours:minutes:seconds like the OLE value
    const v = ln === 'TotalTime' && /^\d+$/.test(s) ? duration(BigInt(s) * 600_000_000n) : /^(true|false)$/.test(s) ? s === 'true' : /^-?\d+$/.test(s) && ln !== 'AppVersion' ? Number(s) : s;
    if (k) put(out, k, ln === 'DocSecurity' && typeof v === 'number' && v ? SECURITY.filter((_, i) => v & (1 << i)).join(', ') || v : v);
    else put(other, c.name, v);
  }
  const cust: Record<string, unknown> = {};
  for (const c of root(custom, 'custom.xml')?.children ?? []) { if (local(c.name) !== 'property') continue; put(cust, c.attrs.name ?? `property ${c.attrs.pid ?? '?'}`, c.children[0] ? variant(c.children[0]) : ''); }
  if (Object.keys(cust).length) out.custom = cust;
  if (Object.keys(other).length) out.other = other;
  return { properties: out, limits };
}
