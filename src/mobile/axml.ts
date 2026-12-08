// Android binary XML and resource table (resources.arsc).
import { escapeXml } from '../util/xml.ts';
import { plural } from '../util/cut.ts';

const ATTR: Record<number, string> = { 0x01010000: 'theme', 0x01010001: 'label', 0x01010002: 'icon', 0x01010003: 'name', 0x01010004: 'manageSpaceActivity', 0x01010005: 'allowClearUserData', 0x01010006: 'permission', 0x01010007: 'readPermission', 0x01010008: 'writePermission', 0x01010009: 'protectionLevel', 0x0101000a: 'permissionGroup', 0x0101000b: 'sharedUserId', 0x0101000c: 'hasCode', 0x0101000d: 'persistent', 0x0101000e: 'enabled', 0x0101000f: 'debuggable', 0x01010010: 'exported', 0x01010011: 'process', 0x01010012: 'taskAffinity', 0x01010013: 'multiprocess', 0x01010014: 'finishOnTaskLaunch', 0x01010015: 'clearTaskOnLaunch', 0x01010016: 'stateNotNeeded', 0x01010017: 'excludeFromRecents', 0x01010018: 'authorities', 0x01010019: 'syncable', 0x0101001a: 'initOrder', 0x0101001b: 'grantUriPermissions', 0x0101001c: 'priority', 0x0101001d: 'launchMode', 0x0101001e: 'screenOrientation', 0x0101001f: 'configChanges', 0x01010020: 'description', 0x01010021: 'targetPackage', 0x01010022: 'handleProfiling', 0x01010023: 'functionalTest', 0x01010024: 'value', 0x01010025: 'resource', 0x01010026: 'mimeType', 0x01010027: 'scheme', 0x01010028: 'host', 0x01010029: 'port', 0x0101002a: 'path', 0x0101002b: 'pathPrefix', 0x0101002c: 'pathPattern', 0x0101002d: 'action', 0x0101002e: 'data', 0x0101002f: 'targetClass', 0x0101020c: 'minSdkVersion', 0x0101021b: 'versionCode', 0x0101021c: 'versionName', 0x01010270: 'targetSdkVersion', 0x01010271: 'maxSdkVersion', 0x01010272: 'testOnly', 0x01010280: 'allowBackup', 0x01010281: 'glEsVersion', 0x0101028e: 'required', 0x01010299: 'installLocation', 0x010102b7: 'installLocation', 0x010102d3: 'hardwareAccelerated', 0x01010473: 'requiredAccountType', 0x010103af: 'supportsRtl', 0x010103f2: 'banner', 0x010104d6: 'resizeableActivity', 0x010104ea: 'networkSecurityConfig', 0x010104ec: 'usesCleartextTraffic', 0x010104ee: 'extractNativeLibs', 0x010104f4: 'directBootAware', 0x010104f6: 'roundIcon', 0x0101052c: 'roundIcon', 0x01010527: 'networkSecurityConfig', 0x01010572: 'compileSdkVersion', 0x01010573: 'compileSdkVersionCodename', 0x0101057a: 'appComponentFactory', 0x01010594: 'usesNonSdkApi', 0x01010599: 'foregroundServiceType', 0x01010603: 'requestLegacyExternalStorage', 0x010104f2: 'fullBackupContent', 0x010104eb: 'fullBackupContent', 0x01010616: 'preserveLegacyExternalStorage', 0x0101063e: 'dataExtractionRules', 0x0101064b: 'localeConfig', 0x0101064f: 'enableOnBackInvokedCallback' };
const CFG_UNITS = ['px', 'dip', 'sp', 'pt', 'in', 'mm'];

/** String table (UTF-8 or UTF-16). */
export function stringPool(b: Buffer, o: number): string[] {
  const hs = b.readUInt16LE(o + 2), n = b.readUInt32LE(o + 8), fl = b.readUInt32LE(o + 16), ss = b.readUInt32LE(o + 20), utf8 = !!(fl & 0x100), size = b.readUInt32LE(o + 4), out: string[] = [];
  if (n > 5_000_000) throw new Error('invalid string table');
  for (let i = 0; i < n; i++) {
    try {
      let p = o + ss + b.readUInt32LE(o + hs + i * 4);
      if (p >= o + size) { out.push(''); continue; }
      if (utf8) { let l = b[p++]; if (l & 0x80) l = ((l & 0x7f) << 8) | b[p++]; let m = b[p++]; if (m & 0x80) m = ((m & 0x7f) << 8) | b[p++]; out.push(b.toString('utf8', p, p + m)); }
      else { let l = b.readUInt16LE(p); p += 2; if (l & 0x8000) { l = ((l & 0x7fff) << 16) | b.readUInt16LE(p); p += 2; } out.push(b.toString('utf16le', p, p + l * 2)); }
    } catch { out.push(''); }
  }
  return out;
}
export function complexNum(d: number): number { return ((d & 0xffffff00) >> 8) * [1 / 256 ** 0, 1 / 128, 1 / 32768, 1 / 8388608][(d >> 4) & 3] * 1; }
export function fmtValue(type: number, data: number, str: (i: number) => string, ref?: (id: number) => string | undefined): string {
  switch (type) {
    case 0x00: return data === 1 ? '@empty' : '@null';
    case 0x01: case 0x07: return data ? `@${ref?.(data) ?? '0x' + data.toString(16).padStart(8, '0')}` : '@null';
    case 0x02: case 0x08: return `?${ref?.(data) ?? '0x' + data.toString(16).padStart(8, '0')}`;
    case 0x03: return str(data);
    case 0x04: { const x = Buffer.alloc(4); x.writeUInt32LE(data >>> 0); return String(Math.round(x.readFloatLE(0) * 1e6) / 1e6); }
    case 0x05: return `${Math.round(complexNum(data) * 1000) / 1000}${CFG_UNITS[data & 15] ?? ''}`;
    case 0x06: return `${Math.round(complexNum(data) * 100000) / 1000}${['%', '%p'][data & 15] ?? ''}`;
    case 0x10: return String(data | 0);
    case 0x11: return '0x' + (data >>> 0).toString(16);
    case 0x12: return data ? 'true' : 'false';
    case 0x1c: case 0x1d: case 0x1e: case 0x1f: return '#' + (data >>> 0).toString(16).padStart(8, '0');
  }
  return `(0x${type.toString(16)})0x${(data >>> 0).toString(16)}`;
}
export interface XNode { name: string; attrs: { ns: string; name: string; value: string; raw?: number; type?: number; id?: number }[]; kids: XNode[]; text?: string; line: number }
export function parseAxml(b: Buffer, ref?: (id: number) => string | undefined): XNode {
  if (b.length < 8 || b.readUInt16LE(0) !== 3) throw new Error('Android binary XML expected');
  const root: XNode = { name: '#document', attrs: [], kids: [], line: 0 }, stack = [root];
  let strs: string[] = [], ids: number[] = [];
  const ns = new Map<string, string>(), S = (i: number) => (i === 0xffffffff || i === -1 ? '' : strs[i] ?? '');
  for (let p = b.readUInt16LE(2) || 8; p + 8 <= b.length;) {
    const t = b.readUInt16LE(p), hs = b.readUInt16LE(p + 2), sz = b.readUInt32LE(p + 4);
    if (sz < 8 || p + sz > b.length + 4) break;
    if (t === 1) { try { strs = stringPool(b, p); } catch { /* unreadable table */ } }
    else if (t === 0x0180) ids = Array.from({ length: (sz - hs) >> 2 }, (_, i) => b.readUInt32LE(p + hs + i * 4));
    else if (t === 0x0100) ns.set(S(b.readUInt32LE(p + hs + 4)), S(b.readUInt32LE(p + hs)));
    else if (t === 0x0102) {
      const q = p + hs, n: XNode = { name: S(b.readUInt32LE(q + 4)), attrs: [], kids: [], line: b.readUInt32LE(p + 8) };
      const as = b.readUInt16LE(q + 8), asz = b.readUInt16LE(q + 10) || 20, ac = b.readUInt16LE(q + 12);
      for (let i = 0; i < ac; i++) { const a = q + as + i * asz; if (a + 20 > b.length) break; const ni = b.readUInt32LE(a + 4), raw = b.readUInt32LE(a + 8), ty = b[a + 15], d = b.readUInt32LE(a + 16), id = ids[ni]; const nm = S(ni) || (id ? ATTR[id] ?? `attr_${id.toString(16)}` : `attr${ni}`); const uri = S(b.readUInt32LE(a)); n.attrs.push({ ns: uri ? ns.get(uri) || (uri.includes('android') ? 'android' : 'ns') : id !== undefined && id >>> 24 === 1 ? 'android' : '', name: id !== undefined && ATTR[id] && !S(ni) ? ATTR[id] : nm, value: raw !== 0xffffffff && ty === 3 ? S(raw) : fmtValue(ty, d, S, ref), raw: d, type: ty, id }); }
      stack[stack.length - 1].kids.push(n); stack.push(n);
    } else if (t === 0x0103) { if (stack.length > 1) stack.pop(); }
    else if (t === 0x0104) { const s = S(b.readUInt32LE(p + hs)); if (s.trim()) stack[stack.length - 1].kids.push({ name: '#text', attrs: [], kids: [], text: s, line: 0 }); }
    p += sz;
  }
  return root.kids[0] ?? root;
}
export function xmlText(n: XNode, d = 0): string {
  const I = '  '.repeat(d);
  if (n.name === '#text') return I + escapeXml(n.text ?? '');
  const a = n.attrs.map((x) => ` ${x.ns ? x.ns + ':' : ''}${x.name}="${escapeXml(x.value)}"`), attrs = a.join('').length > 110 ? a.map((x) => `\n${I}    ${x.trim()}`).join('') : a.join('');
  return n.kids.length ? `${I}<${n.name}${attrs}>\n${n.kids.map((k) => xmlText(k, d + 1)).join('\n')}\n${I}</${n.name}>` : `${I}<${n.name}${attrs}/>`;
}
export const attr = (n: XNode | undefined, name: string) => n?.attrs.find((a) => a.name === name)?.value;
export const findAll = (n: XNode, name: string): XNode[] => [...(n.name === name ? [n] : []), ...n.kids.flatMap((k) => findAll(k, name))];

export interface ResEntry { id: number; type: string; name: string; values: { config: string; value: string; raw?: number; vtype?: number; bag?: { key: string; value: string }[] }[] }
export class Arsc {
  readonly entries = new Map<number, ResEntry>(); packages: { id: number; name: string }[] = []; strings: string[] = [];
  constructor(b: Buffer) {
    if (b.readUInt16LE(0) !== 2) throw new Error('resources.arsc expected');
    const S = (i: number) => this.strings[i] ?? '';
    for (let p = b.readUInt16LE(2); p + 8 <= b.length;) {
      const t = b.readUInt16LE(p), sz = b.readUInt32LE(p + 4);
      if (sz < 8) break;
      if (t === 1) this.strings = stringPool(b, p);
      else if (t === 0x0200) {
        const id = b.readUInt32LE(p + 8), name = b.toString('utf16le', p + 12, p + 12 + 256).replace(/\0.*$/s, '');
        this.packages.push({ id, name });
        const ts = b.readUInt32LE(p + 268), ks = b.readUInt32LE(p + 276), types = ts ? stringPool(b, p + ts) : [], keys = ks ? stringPool(b, p + ks) : [];
        const tidOff = b.readUInt16LE(p + 2) >= 288 ? b.readUInt32LE(p + 284) : 0;
        for (let q = p + b.readUInt16LE(p + 2); q + 8 <= p + sz;) {
          const ct = b.readUInt16LE(q), ch = b.readUInt16LE(q + 2), cs = b.readUInt32LE(q + 4);
          if (cs < 8) break;
          if (ct === 0x0201) {
            const tid = b[q + 8], fl = b[q + 9], n = b.readUInt32LE(q + 12), es = b.readUInt32LE(q + 16), cfg = config(b, q + 20), ty = types[tid - 1 - tidOff] ?? `type${tid}`;
            const add = (idx: number, off: number) => {
              const e = q + es + off;
              if (e + 8 > b.length) return;
              const flags = b.readUInt16LE(e + 2), rid = ((id << 24) | (tid << 16) | idx) >>> 0;
              let key: number, value = '', raw: number | undefined, vtype: number | undefined, bag: { key: string; value: string }[] | undefined;
              if (flags & 8) { key = b.readUInt16LE(e); vtype = flags >> 8; raw = b.readUInt32LE(e + 4); value = fmtValue(vtype, raw, S, (x) => this.nameOf(x)); }
              else {
                key = b.readUInt32LE(e + 4);
                if (flags & 1) { const parent = b.readUInt32LE(e + 8), cnt = b.readUInt32LE(e + 12); bag = []; for (let k = 0, z = e + 16; k < cnt && z + 12 <= b.length && k < 5000; k++, z += 12) { const nm = b.readUInt32LE(z); bag.push({ key: nm >>> 24 === 2 ? ({ 4: 'other', 5: 'zero', 6: 'one', 7: 'two', 8: 'few', 9: 'many' } as any)[nm & 0xffff] ?? String(nm & 0xffff) : this.nameOf(nm) ?? (nm >>> 24 === 1 && nm >>> 16 === 0x100 ? `^${nm & 0xffff}` : '0x' + nm.toString(16)), value: fmtValue(b[z + 7], b.readUInt32LE(z + 8), S, (x) => this.nameOf(x)) }); } value = `{${parent ? ` parent ${this.nameOf(parent) ?? '0x' + parent.toString(16)};` : ''} ${plural(bag.length, 'value')} }`; }
                else { vtype = b[e + 11]; raw = b.readUInt32LE(e + 12); value = fmtValue(vtype, raw, S, (x) => this.nameOf(x)); }
              }
              let r = this.entries.get(rid);
              if (!r) { r = { id: rid, type: ty, name: keys[key] ?? `entry${idx}`, values: [] }; this.entries.set(rid, r); }
              r.values.push({ config: cfg, value, raw, vtype, bag });
            };
            if (fl & 1) for (let k = 0; k < n; k++) { const x = b.readUInt32LE(q + ch + k * 4); add(x & 0xffff, (x >>> 16) * 4); }
            else if (fl & 2) for (let k = 0; k < n; k++) { const x = b.readUInt16LE(q + ch + k * 2); if (x !== 0xffff) add(k, x * 4); }
            else for (let k = 0; k < n && q + ch + k * 4 + 4 <= b.length; k++) { const x = b.readUInt32LE(q + ch + k * 4); if (x !== 0xffffffff) add(k, x); }
          }
          q += cs;
        }
      }
      p += sz;
    }
    // Second pass: the references read before the definition of their name
    for (const e of this.entries.values()) for (const v of e.values) if (v.raw !== undefined && (v.vtype === 1 || v.vtype === 2)) v.value = fmtValue(v.vtype, v.raw, S, (x) => this.nameOf(x));
  }
  nameOf(id: number): string | undefined { const e = this.entries.get(id >>> 0); return e ? `${e.type}/${e.name}` : id >>> 24 === 1 ? `android:0x${(id >>> 0).toString(16)}` : undefined; }
  /** Final value of a resource, following the references. */
  resolve(id: number, depth = 0): string | undefined { const e = this.entries.get(id >>> 0); if (!e || depth > 8) return undefined; const v = e.values.find((x) => x.config === 'default') ?? e.values[0]; if (!v) return undefined; if (v.vtype === 1 && v.raw !== undefined) return this.resolve(v.raw, depth + 1) ?? v.value; return v.value; }
  find(q: string): ResEntry[] { const l = q.toLowerCase(); if (/^0x[0-9a-f]+$/i.test(q)) { const e = this.entries.get(Number(q)); return e ? [e] : []; } return [...this.entries.values()].filter((e) => `${e.type}/${e.name}`.toLowerCase().includes(l) || e.values.some((v) => v.value.toLowerCase().includes(l))); }
}
function config(b: Buffer, o: number): string {
  const sz = b.readUInt32LE(o), out: string[] = [];
  const u16 = (k: number) => (k + 2 <= sz ? b.readUInt16LE(o + k) : 0), u8 = (k: number) => (k < sz ? b[o + k] : 0);
  if (u16(4)) out.push(`mcc${u16(4)}`);
  if (u16(6)) out.push(`mnc${u16(6)}`);
  const lc = (k: number, base: number) => { const a = u8(k), c = u8(k + 1); if (!a) return ''; if (a & 0x80) return String.fromCharCode(base + (c & 0x1f), base + (((c & 0xe0) >> 5) | ((a & 3) << 3)), base + ((a & 0x7c) >> 2)); return String.fromCharCode(a, c); };
  const lang = lc(8, 0x61), reg = lc(10, 0x30);
  if (lang) out.push(reg ? `${lang}-r${reg}` : lang);
  if (u8(12)) out.push(['', 'port', 'land', 'square'][u8(12)] ?? '');
  const dpi = u16(14);
  if (dpi) out.push(({ 120: 'ldpi', 160: 'mdpi', 213: 'tvdpi', 240: 'hdpi', 320: 'xhdpi', 480: 'xxhdpi', 640: 'xxxhdpi', 0xfffe: 'anydpi', 0xffff: 'nodpi' } as any)[dpi] ?? `${dpi}dpi`);
  if (sz >= 28 && u16(24)) out.push(`v${u16(24)}`);
  if (sz >= 32) { const sl = u8(28) & 0x0f; if (sl) out.push(['', 'small', 'normal', 'large', 'xlarge'][sl] ?? ''); const ui = u8(29) & 0x30; if (ui === 0x20) out.push('night'); else if (ui === 0x10) out.push('notnight'); if (u16(30)) out.push(`sw${u16(30)}dp`); }
  if (sz >= 36) { if (u16(32)) out.push(`w${u16(32)}dp`); if (u16(34)) out.push(`h${u16(34)}dp`); }
  return out.filter(Boolean).join('-') || 'default';
}
