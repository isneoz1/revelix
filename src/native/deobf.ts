// Désobscurcissement statique de scripts (PowerShell, VBScript/VBA, batch, JavaScript simple) : rien n'est exécuté.
// Les expressions dont la valeur se calcule sans exécuter le script sont remplacées par cette valeur, jusqu'à ce que
// plus rien ne change ; les charges décodées (Base64, flux compressés, -EncodedCommand, Invoke-Expression, Execute)
// deviennent des couches, elles-mêmes désobscurcies.
import { gunzipSync, inflateRawSync, inflateSync } from 'node:zlib';

export type Lang = 'powershell' | 'vbscript' | 'batch' | 'javascript';
export interface Layer { kind: string; lang: Lang | 'binaire'; text: string; depth: number }
export interface Deobf { lang: Lang; text: string; layers: Layer[]; passes: number; behaviors: string[]; notes: string[] }

const MAX_PASSES = 60, MAX_LEN = 4 << 20, MAX_LAYERS = 40;

export function guessLang(s: string, hint = ''): Lang {
  const h = hint.toLowerCase();
  if (/powershell|ps1|psm1/.test(h)) return 'powershell';
  if (/vbs|vba|vbe|vbscript|wsf|hta/.test(h) && !/<script[^>]+javascript/i.test(s)) return 'vbscript';
  if (/batch|\bbat\b|\bcmd\b/.test(h)) return 'batch';
  if (/\bjs\b|javascript|jse/.test(h)) return 'javascript';
  const score = (re: RegExp) => (s.match(re) ?? []).length;
  const ps = score(/\$\w+|-join|\[char\]|\biex\b|invoke-|new-object|-f\s*'|-bxor|\[convert\]::|`[a-z]/gi);
  const vb = score(/\bdim\b|\bchrw?\(|\bcreateobject\b|\bwscript\.|\bend (?:sub|function)\b|\bset \w+ = |"\s*&\s*"/gi);
  const bat = score(/^@?echo off|^\s*set\s+["\w]|%\w+(?::~-?\d+(?:,-?\d+)?)?%|\^[a-z]|\bgoto\b|^::|\bcall :/gim);
  const js = score(/\bvar\s|\bfunction\s*\(|fromcharcode|\beval\(|\bactivexobject\b|=>|\bconst\s|\blet\s/gi);
  const best = Math.max(ps, vb, bat, js);
  return best === 0 ? 'powershell' : best === ps ? 'powershell' : best === vb ? 'vbscript' : best === bat ? 'batch' : 'javascript';
}

// ───── littéraux PowerShell ─────
const SQ = "'(?:[^']|'')*'";
const psq = (s: string) => `'${s.replace(/'/g, "''")}'`;
const unq = (lit: string) => lit.slice(1, -1).replace(/''/g, "'");
const lits = (list: string) => [...list.matchAll(new RegExp(SQ, 'g'))].map((m) => unq(m[0]));
const numv = (s: string) => (/^0x/i.test(s.trim()) ? parseInt(s.trim(), 16) : parseInt(s.trim(), 10));
const printableText = (b: Buffer) => { if (!b.length) return false; let n = 0; for (const c of b) if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) n++; return n / b.length > 0.85; };
/** Texte d'un contenu décodé : UTF-16 LE, UTF-8, ou null si binaire. */
function asText(b: Buffer): string | null {
  if (b.length >= 4 && b.length % 2 === 0) { let z = 0; for (let i = 1; i < b.length; i += 2) if (!b[i]) z++; if (z > b.length * 0.4) { const t = b.toString('utf16le'); if (printableText(Buffer.from(t, 'latin1'))) return t; } }
  return printableText(b) ? b.toString('utf8') : null;
}
function unpack(b: Buffer): Buffer {
  if (b.length > 2 && b[0] === 0x1f && b[1] === 0x8b) { try { return gunzipSync(b); } catch { /* */ } }
  try { return inflateRawSync(b); } catch { /* */ }
  try { return inflateSync(b); } catch { /* */ }
  return b;
}
const ENV: Record<string, string> = { comspec: 'C:\\WINDOWS\\system32\\cmd.exe', pshome: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0', shellid: 'Microsoft.PowerShell', verbosepreference: 'SilentlyContinue', systemroot: 'C:\\WINDOWS', windir: 'C:\\WINDOWS', public: 'C:\\Users\\Public', programdata: 'C:\\ProgramData', allusersprofile: 'C:\\ProgramData', programfiles: 'C:\\Program Files', commonprogramfiles: 'C:\\Program Files\\Common Files', systemdrive: 'C:', os: 'Windows_NT', pathext: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC', processor_architecture: 'AMD64' };
const CANON = ['Invoke-Expression', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Invoke-Command', 'Invoke-Item', 'New-Object', 'Start-Process', 'Start-Sleep', 'Set-MpPreference', 'Add-MpPreference', 'Set-ExecutionPolicy', 'Get-WmiObject', 'Invoke-WmiMethod', 'Start-BitsTransfer', 'Out-File', 'Set-Content', 'Add-Type', 'DownloadString', 'DownloadFile', 'DownloadData', 'UploadString', 'Net.WebClient', 'FromBase64String', 'GetString', 'Reflection.Assembly', 'Load', 'EntryPoint', 'Invoke', 'GzipStream', 'DeflateStream', 'MemoryStream', 'StreamReader', 'ReadToEnd', 'CompressionMode', 'Decompress'];

type R = [number, number][];
/** Littéraux d'un script PowerShell : guillemets simples, doubles, chaînes ici (@' '@), commentaires sautés. */
function psRanges(t: string): { sq: R; dq: R } {
  const sq: R = [], dq: R = [];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === '<' && t[i + 1] === '#') { const e = t.indexOf('#>', i + 2); i = e < 0 ? t.length : e + 1; continue; }
    if (c === '#') { const e = t.indexOf('\n', i); i = e < 0 ? t.length : e; continue; }
    if (c === '@' && (t[i + 1] === "'" || t[i + 1] === '"') && (t[i + 2] === '\n' || t[i + 2] === '\r')) { const q = t[i + 1], e = t.indexOf(`\n${q}@`, i + 2), end = e < 0 ? t.length : e + 3; (q === "'" ? sq : dq).push([i, end]); i = end - 1; continue; }
    if (c === "'") { let j = i + 1; for (; j < t.length; j++) { if (t[j] === "'") { if (t[j + 1] === "'") { j++; continue; } break; } } sq.push([i, j + 1]); i = j; continue; }
    if (c === '"') { let j = i + 1; for (; j < t.length; j++) { if (t[j] === '`') { j++; continue; } if (t[j] === '"') { if (t[j + 1] === '"') { j++; continue; } break; } } dq.push([i, j + 1]); i = j; continue; }
  }
  return { sq, dq };
}
/** Littéraux VBScript ("…" avec "" doublés) ; commentaires ' et Rem sautés. */
function vbRanges(t: string): R {
  const r: R = [];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === "'" || (/^rem\s/i.test(t.slice(i, i + 4)) && (i === 0 || /[\s:]/.test(t[i - 1])))) { const e = t.indexOf('\n', i); i = e < 0 ? t.length : e; continue; }
    if (c === '"') { let j = i + 1; for (; j < t.length; j++) { if (t[j] === '"') { if (t[j + 1] === '"') { j++; continue; } break; } } r.push([i, j + 1]); i = j; }
  }
  return r;
}
const within = (rs: R, i: number) => { let lo = 0, hi = rs.length - 1; while (lo <= hi) { const m = (lo + hi) >> 1; if (rs[m][1] <= i) lo = m + 1; else if (rs[m][0] > i) hi = m - 1; else return true; } return false; };
/** Remplacement limité au code (hors littéraux `rs`). */
function codeOnly(t: string, re: RegExp, rs: R, fn: (...a: any[]) => string): string {
  return t.replace(re, (...a: any[]) => (within(rs, a[a.length - 2] as number) ? a[0] : fn(...a)));
}

function psPass(s: string, layers: (kind: string, text: string) => void): string {
  let t = s;
  let rg = psRanges(t);
  // Accents graves d'échappement devant des caractères ordinaires, hors guillemets simples : I`E`X → IEX.
  t = codeOnly(t, /`([^0abefnrtuv`"'$\s{])/gi, rg.sq, (_m, ch) => ch);
  rg = psRanges(t);
  // Chaînes entre guillemets doubles sans interpolation → guillemets simples (forme unique pour la suite).
  for (const [a, b] of [...rg.dq].reverse()) { const body = t.slice(a + 1, b - 1); if (t[a] === '"' && b - a >= 2 && t[b - 1] === '"' && !/[$`\r\n]/.test(body)) t = t.slice(0, a) + psq(body.replace(/""/g, '"')) + t.slice(b); }
  // Variables d'environnement indexées : $env:ComSpec[4,15,25]-join'' → 'Iex'.
  t = t.replace(/\$(?:env:)?(comspec|pshome|shellid|verbosepreference)\s*\[\s*((?:\d+\s*,\s*)*\d+)\s*\]\s*-join\s*(?:''|"")/gi, (_m, v, idx) => psq(idx.split(',').map((i: string) => ENV[v.toLowerCase()][Number(i)] ?? '').join('')));
  t = t.replace(/\$(?:env:)?(comspec|pshome|shellid)\s*\[\s*(\d+)\s*\]/gi, (_m, v, i) => psq(ENV[v.toLowerCase()][Number(i)] ?? ''));
  // [char]72, [char]0x48
  t = t.replace(/\[char\]\s*\(?\s*(0x[0-9a-f]+|\d+)\s*\)?/gi, (_m, n) => psq(String.fromCharCode(numv(n))));
  // [char[]](72,101) et (72,101|%{[char]$_}) (avec -bxor éventuel)
  t = t.replace(/\[char\[\]\]\s*\(\s*((?:(?:0x[0-9a-f]+|\d+)\s*,\s*)*(?:0x[0-9a-f]+|\d+))\s*\)/gi, (_m, l) => psq(l.split(',').map((n: string) => String.fromCharCode(numv(n))).join('')));
  t = t.replace(/\(\s*\(?\s*((?:(?:0x[0-9a-f]+|\d+)\s*,\s*)+(?:0x[0-9a-f]+|\d+))\s*\)?\s*\|\s*(?:%|foreach(?:-object)?)\s*\{\s*\[char\]\s*\(?\s*\$_\s*(?:-bxor\s*(0x[0-9a-f]+|\d+)\s*)?\)?\s*\}\s*\)\s*-join\s*''/gi, (_m, l, k) => psq(l.split(',').map((n: string) => String.fromCharCode(numv(n) ^ (k ? numv(k) : 0))).join('')));
  // [Text.Encoding]::UTF8.GetString([byte[]](…)) et (… ,[Convert]::FromBase64String('…'))
  t = t.replace(/\[(?:System\.)?Text\.Encoding\]::(Unicode|UTF8|ASCII|Default|UTF32|BigEndianUnicode)\.GetString\(\s*\[byte\[\]\]\s*\(\s*((?:(?:0x[0-9a-f]+|\d+)\s*,\s*)*(?:0x[0-9a-f]+|\d+))\s*\)\s*\)/gi, (_m, enc, l) => { const b = Buffer.from(l.split(',').map(numv)); return psq(enc.toLowerCase() === 'unicode' ? b.toString('utf16le') : b.toString('utf8')); });
  t = t.replace(new RegExp(String.raw`\[(?:System\.)?Text\.Encoding\]::(Unicode|UTF8|ASCII|Default|UTF32|BigEndianUnicode)\.GetString\(\s*\[(?:System\.)?Convert\]::FromBase64String\(\s*(${SQ})\s*\)\s*\)`, 'gi'), (_m, enc, lit) => { const b = Buffer.from(unq(lit), 'base64'); const e = enc.toLowerCase(), txt = e === 'unicode' ? b.toString('utf16le') : e === 'bigendianunicode' ? Buffer.from(b).swap16().toString('utf16le') : b.toString('utf8'); layers('Base64', txt); return psq(txt); });
  // Flux compressés : DeflateStream / GzipStream sur FromBase64String('…') → texte décompressé.
  t = t.replace(new RegExp(String.raw`\(?\s*New-Object\s+(?:System\.)?IO\.StreamReader\s*\(\s*\(?\s*New-Object\s+(?:System\.)?IO\.Compression\.(?:Gzip|Deflate)Stream\s*\(\s*(?:\[(?:System\.)?IO\.MemoryStream\]\s*)?\(?\s*(?:New-Object\s+(?:System\.)?IO\.MemoryStream\s*\(\s*,?\s*)?\[(?:System\.)?Convert\]::FromBase64String\(\s*(${SQ})\s*\)\s*\)?\s*,\s*\[(?:System\.)?IO\.Compression\.CompressionMode\]::Decompress\s*\)\s*\)?\s*(?:,\s*\[(?:System\.)?Text\.Encoding\]::\w+\s*)?\)\s*\)?\s*\.ReadToEnd\(\s*\)`, 'gi'), (_m, lit) => { const b = unpack(Buffer.from(unq(lit), 'base64')), txt = asText(b) ?? b.toString('latin1'); layers('flux compressé', txt); return psq(txt); });
  // Concaténation de littéraux, parenthèses autour d'un seul littéral.
  for (let k = 0; k < 4; k++) t = t.replace(new RegExp(`(${SQ})\\s*\\+\\s*(${SQ})`, 'g'), (_m, a, b) => psq(unq(a) + unq(b)));
  t = t.replace(new RegExp(`(?<![\\w\\]\\$])\\(\\s*(${SQ})\\s*\\)`, 'g'), '$1');
  // Opérateur de format : '{1}{0}' -f 'b','a'
  t = t.replace(new RegExp(`(${SQ})\\s*-f\\s*((?:${SQ}\\s*,\\s*)*${SQ})(?!\\s*[,+])`, 'gi'), (_m, f, l) => { const args = lits(l); return psq(unq(f).replace(/\{\{/g, '\u0001').replace(/\}\}/g, '\u0002').replace(/\{(\d+)(?:,[^}]*)?(?::[^}]*)?\}/g, (z, i) => args[Number(i)] ?? z).replace(/\u0001/g, '{').replace(/\u0002/g, '}')); });
  // -join : ('a','b') -join '' ; -join ('a','b') ; 'abc' -join ''
  t = t.replace(new RegExp(`\\(\\s*((?:${SQ}\\s*,\\s*)+${SQ})\\s*\\)\\s*-join\\s*(${SQ})`, 'gi'), (_m, l, sep) => psq(lits(l).join(unq(sep))));
  t = t.replace(new RegExp(`-join\\s*\\(\\s*((?:${SQ}\\s*,\\s*)+${SQ})\\s*\\)`, 'gi'), (_m, l) => psq(lits(l).join('')));
  t = t.replace(new RegExp(`(?<![\\w\\]])(${SQ})\\s*-join\\s*(?:''|${SQ})`, 'gi'), '$1');
  t = t.replace(new RegExp(`(?<=(?:^|[=(;|,{])\\s*)-join\\s*(${SQ})`, 'gi'), '$1');
  // [string]::Join('', 'a', 'b')
  t = t.replace(new RegExp(`\\[string\\]::join\\(\\s*(${SQ})\\s*,\\s*((?:${SQ}\\s*,\\s*)*${SQ})\\s*\\)`, 'gi'), (_m, sep, l) => psq(lits(l).join(unq(sep))));
  // Inversion : 'cba'[-1..-3] -join ''
  t = t.replace(new RegExp(`(?:\\(\\s*)?(${SQ})\\s*\\)?\\s*\\[\\s*-1\\s*\\.\\.\\s*-\\s*\\(?\\s*(\\d+)\\s*\\)?\\s*\\]\\s*-join\\s*''`, 'gi'), (_m, lit, n) => psq([...unq(lit)].reverse().slice(0, Number(n)).join('')));
  // .Replace('x','y') et -replace 'x','y' sur des littéraux
  t = t.replace(new RegExp(`(${SQ})\\s*\\.replace\\(\\s*(${SQ})\\s*,\\s*(${SQ})\\s*\\)`, 'gi'), (_m, s0, a, b) => psq(unq(s0).split(unq(a)).join(unq(b))));
  t = t.replace(new RegExp(`(${SQ})\\s*-c?replace\\s*(${SQ})\\s*,\\s*(${SQ})`, 'gi'), (m, s0, a, b) => { try { return psq(unq(s0).replace(new RegExp(unq(a), /-creplace/i.test(m) ? 'g' : 'gi'), unq(b).replace(/\$(\d)/g, '$$$1'))); } catch { return m; } });
  // .ToLower() / .ToUpper() / .Trim()
  t = t.replace(new RegExp(`(${SQ})\\s*\\.(tolower|toupper|trim)\\(\\s*\\)`, 'gi'), (_m, s0, f) => { const v = unq(s0); return psq(/lower/i.test(f) ? v.toLowerCase() : /upper/i.test(f) ? v.toUpperCase() : v.trim()); });
  // -EncodedCommand (n'importe quel préfixe) : Base64 en UTF-16 LE
  t = t.replace(/(\s)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+['"]?([A-Za-z0-9+/]{16,}={0,2})['"]?/gi, (m, sp, b64) => { const txt = Buffer.from(b64, 'base64').toString('utf16le'); if (!printableText(Buffer.from(txt, 'latin1'))) return m; layers('-EncodedCommand', txt); return `${sp}-Command ${psq(txt)}`; });
  // Noms d'appels : & 'iex', .('IEX') → Invoke-Expression ; casse normalisée des cmdlets connues (hors littéraux).
  t = t.replace(/(?:&|\.)\s*\(?\s*'(?:iex|invoke-expression)'\s*\)?\s*/gi, 'Invoke-Expression ');
  rg = psRanges(t);
  const lit = [...rg.sq, ...rg.dq].sort((m, n) => m[0] - n[0]);
  t = codeOnly(t, /\biex\b/gi, lit, () => 'Invoke-Expression');
  for (const w of CANON) { const r2 = psRanges(t), l2 = [...r2.sq, ...r2.dq].sort((m, n) => m[0] - n[0]); t = codeOnly(t, new RegExp(`(?<![\\w-])${w.replace(/[.-]/g, (c) => '\\' + c)}(?![\\w-])`, 'gi'), l2, () => w); }
  // Invoke-Expression 'code' → couche
  t.replace(new RegExp(`Invoke-Expression\\s*\\(?\\s*(${SQ})`, 'g'), (m, l0) => { const v = unq(l0); if (v.length >= 8) layers('Invoke-Expression', v); return m; });
  // Propagation des constantes : $a = 'texte' affectée une seule fois ; dans une chaîne à guillemets doubles, la
  // valeur est insérée telle quelle, jamais dans une chaîne à guillemets simples (pas d'interpolation).
  const assigns = new Map<string, string[]>();
  for (const m of t.matchAll(new RegExp(`(?:^|[;\\n{(])\\s*\\$(\\w+)\\s*=\\s*(${SQ})\\s*(?=[;\\n})]|$)`, 'gi'))) { const k = m[1].toLowerCase(); assigns.set(k, [...(assigns.get(k) ?? []), m[2]]); }
  for (const k of [...assigns.keys()]) { const n = [...t.matchAll(new RegExp(`\\$(?:\\{${k}\\}|${k}\\b)\\s*(?:[+\\-*/]?=(?!=)|\\+\\+|--)`, 'gi'))].length; if (n !== 1 || assigns.get(k)!.length !== 1 || /^(?:_|args|input|this|true|false|null|env|psitem|matches|error|host|home|pid|pwd)$/i.test(k)) assigns.delete(k); }
  for (const [k, v] of assigns) {
    const r3 = psRanges(t);
    t = t.replace(new RegExp(`\\$(?:\\{${k}\\}|${k}\\b)(?!\\s*(?:[+\\-*/]?=(?!=)|\\+\\+|--))`, 'gi'), (m, off: number) => (within(r3.sq, off) ? m : within(r3.dq, off) ? unq(v[0]).replace(/[`"$]/g, (ch) => '`' + ch) : v[0]));
  }
  return t;
}

// ───── VBScript / VBA ─────
const VQ = '"(?:[^"]|"")*"';
const vbq = (s: string) => `"${s.replace(/"/g, '""')}"`;
const vunq = (lit: string) => lit.slice(1, -1).replace(/""/g, '"');
/** Évalue une petite expression entière (nombres, &H.., + - * \ / Mod, parenthèses) ; null sinon. */
function arith(e: string): number | null {
  const s = e.replace(/&H([0-9a-f]+)&?/gi, (_m, h) => String(parseInt(h, 16))).replace(/&O([0-7]+)&?/gi, (_m, o) => String(parseInt(o, 8))).replace(/\bmod\b/gi, '%').replace(/\\/g, '/').replace(/\s+/g, '');
  if (!/^[\d+\-*/%()]+$/.test(s) || s.length > 200) return null;
  let i = 0;
  const expr = (): number => { let v = term(); while (s[i] === '+' || s[i] === '-') { const op = s[i++]; const r = term(); v = op === '+' ? v + r : v - r; } return v; };
  const term = (): number => { let v = fact(); while (s[i] === '*' || s[i] === '/' || s[i] === '%') { const op = s[i++]; const r = fact(); v = op === '*' ? v * r : op === '/' ? Math.trunc(v / r) : v % r; } return v; };
  const fact = (): number => { if (s[i] === '-') { i++; return -fact(); } if (s[i] === '(') { i++; const v = expr(); i++; return v; } let j = i; while (/\d/.test(s[j] ?? '')) j++; const v = Number(s.slice(i, j)); i = j; return v; };
  try { const v = expr(); return i === s.length && Number.isFinite(v) ? v : null; } catch { return null; }
}
function vbPass(s: string, layers: (kind: string, text: string) => void): string {
  let t = s;
  t = t.replace(/\bChr[WB]?\$?\s*\(\s*([^()"]{1,60}|(?:[^()"]*\([^()"]*\))+[^()"]*)\s*\)/gi, (m, e) => { const v = arith(e); return v === null || v < 0 || v > 0x10ffff ? m : vbq(String.fromCodePoint(v)); });
  for (let k = 0; k < 4; k++) t = t.replace(new RegExp(`(${VQ})\\s*[&+]\\s*(${VQ})`, 'g'), (_m, a, b) => vbq(vunq(a) + vunq(b)));
  t = t.replace(new RegExp(`(?<![\\w])\\(\\s*(${VQ})\\s*\\)`, 'g'), '$1');
  t = t.replace(new RegExp(`\\bStrReverse\\s*\\(\\s*(${VQ})\\s*\\)`, 'gi'), (_m, a) => vbq([...vunq(a)].reverse().join('')));
  t = t.replace(new RegExp(`\\b([LU])Case\\$?\\s*\\(\\s*(${VQ})\\s*\\)`, 'gi'), (_m, w, a) => vbq(/l/i.test(w) ? vunq(a).toLowerCase() : vunq(a).toUpperCase()));
  t = t.replace(new RegExp(`\\bReplace\\s*\\(\\s*(${VQ})\\s*,\\s*(${VQ})\\s*,\\s*(${VQ})\\s*\\)`, 'gi'), (_m, a, b, c) => vbq(vunq(a).split(vunq(b)).join(vunq(c))));
  t = t.replace(new RegExp(`\\bMid\\$?\\s*\\(\\s*(${VQ})\\s*,\\s*(\\d+)\\s*(?:,\\s*(\\d+)\\s*)?\\)`, 'gi'), (_m, a, p, n) => vbq(vunq(a).substr(Number(p) - 1, n === undefined ? undefined : Number(n))));
  t = t.replace(new RegExp(`\\b(Left|Right)\\$?\\s*\\(\\s*(${VQ})\\s*,\\s*(\\d+)\\s*\\)`, 'gi'), (_m, w, a, n) => { const v = vunq(a); return vbq(/left/i.test(w) ? v.slice(0, Number(n)) : v.slice(Math.max(0, v.length - Number(n)))); });
  t.replace(new RegExp(`\\b(?:Execute(?:Global)?|Eval)\\s*\\(?\\s*(${VQ})`, 'gi'), (m, lit) => { const v = vunq(lit); if (v.length >= 8) layers('Execute', v); return m; });
  // Propagation : x = "texte" affecté une seule fois
  const assigns = new Map<string, string[]>();
  for (const m of t.matchAll(new RegExp(`^[ \\t]*(?:Const\\s+)?(\\w+)\\s*=\\s*(${VQ})\\s*$`, 'gim'))) { const k = m[1].toLowerCase(); assigns.set(k, [...(assigns.get(k) ?? []), m[2]]); }
  for (const [k, v] of assigns) {
    if (v.length !== 1 || /^(?:set|dim|if|then|else|end|for|next|while|wend|call|sub|function)$/i.test(k)) continue;
    const re = new RegExp(`^[ \\t]*(?:Const\\s+)?${k}\\s*=`, 'gim'); if ((t.match(re) ?? []).length !== 1) continue;
    // Jamais dans une déclaration (Dim, ReDim, Private…), ni à gauche d'une affectation.
    t = codeOnly(t, new RegExp(`(?<![\\w.])${k}(?![\\w(])(?!\\s*=[^=])`, 'gi'), vbRanges(t), (...g: any[]) => { const off = g[g.length - 2] as number, line = t.slice(t.lastIndexOf('\n', off - 1) + 1, off); return /^\s*(?:Dim|ReDim|Private|Public|Static|Global|Const|For\s+Each|Function|Sub)\b/i.test(line) ? g[0] : v[0]; });
  }
  return t;
}

// ───── batch ─────
function batchPass(s: string, layers: (kind: string, text: string) => void): string {
  const vars: Record<string, string> = { ...ENV };
  const out: string[] = [];
  const expand = (line: string) => line.replace(/[%!]([\w#$@~\-.]+?)(?::~(-?\d+)(?:,(-?\d+))?|:([^=%!]*)=([^%!]*))?[%!]/g, (m, name, a, b, from, to) => {
    const v = vars[name.toLowerCase()];
    if (v === undefined) return m;
    if (a !== undefined) { let st = Number(a); if (st < 0) st = Math.max(0, v.length + st); let len = b === undefined ? v.length - st : Number(b); if (len < 0) len = Math.max(0, v.length - st + len); return v.substr(st, len); }
    if (from !== undefined) return from ? v.split(new RegExp(from.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i')).join(to) : v;
    return v;
  });
  for (const raw of s.split(/\r?\n/)) {
    let line = raw.replace(/\^\^/g, '\u0001').replace(/\^([^\r\n])/g, '$1').replace(/\u0001/g, '^');
    line = expand(line);
    const m = /^\s*@?set\s+(?:\/a\s+)?"?([\w#$@~\-.]+)=(.*?)"?\s*$/i.exec(line);
    if (m && !/\/p\b/i.test(line)) vars[m[1].toLowerCase()] = m[2];
    out.push(line);
  }
  const t = out.join('\n');
  t.replace(/\bcmd(?:\.exe)?\s+\/[ck]\s+"([^"]{8,})"/gi, (m, inner) => { layers('cmd /c', inner); return m; });
  // PowerShell lancé depuis le script : commande en clair ou -EncodedCommand.
  t.replace(/\bpowershell(?:\.exe)?\b[^"\r\n]*?\s-(?:c|command)\s+"([^"]{8,})"/gi, (m, inner) => { layers('powershell -Command', inner); return m; });
  t.replace(/\bpowershell(?:\.exe)?\b[^\r\n]*?\s-(?:e|ec|en|enc\w*)\s+([A-Za-z0-9+/]{16,}={0,2})/gi, (m, b64) => { const txt = Buffer.from(b64, 'base64').toString('utf16le'); if (printableText(Buffer.from(txt, 'latin1'))) layers('-EncodedCommand', txt); return m; });
  return t;
}

// ───── JavaScript simple (le reste : outil js) ─────
function jsPass(s: string, layers: (kind: string, text: string) => void): string {
  let t = s;
  const jq = (v: string) => JSON.stringify(v);
  t = t.replace(/String\.fromCharCode\(\s*((?:(?:0x[0-9a-f]+|\d+)\s*,\s*)*(?:0x[0-9a-f]+|\d+))\s*\)/gi, (_m, l) => jq(l.split(',').map((n: string) => String.fromCharCode(numv(n))).join('')));
  t = t.replace(/(["'])((?:\\[\s\S]|(?!\1)[^\\\r\n])*)\1/g, (m, q, body) => { if (!/\\[xu]/.test(body)) return m; try { return jq(JSON.parse(`"${body.replace(/\\x([0-9a-f]{2})/gi, '\\u00$1').replace(/\\'/g, "'").replace(/"/g, '\\"')}"`)); } catch { return m; } });
  for (let k = 0; k < 4; k++) t = t.replace(/"((?:\\.|[^"\\])*)"\s*\+\s*"((?:\\.|[^"\\])*)"/g, (_m, a, b) => `"${a}${b}"`);
  t = t.replace(/\b(?:unescape|decodeURIComponent)\(\s*"([^"]*)"\s*\)/g, (m, v) => { try { return jq(decodeURIComponent(v.replace(/%u([0-9a-f]{4})/gi, (_z: string, h: string) => String.fromCharCode(parseInt(h, 16))))); } catch { return m; } });
  t = t.replace(/\batob\(\s*"([A-Za-z0-9+/=]{8,})"\s*\)/g, (m, v) => { const b = Buffer.from(v, 'base64'); const x = asText(b); if (x === null) return m; layers('atob', x); return jq(x); });
  t.replace(/\beval\s*\(\s*"((?:\\.|[^"\\]){8,})"\s*\)/g, (m, v) => { try { layers('eval', JSON.parse(`"${v}"`)); } catch { /* */ } return m; });
  return t;
}

const PASS: Record<Lang, typeof psPass> = { powershell: psPass, vbscript: vbPass, batch: batchPass, javascript: jsPass };
const BEHAVIORS: [RegExp, string][] = [
  [/DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|Net\.WebClient|Start-BitsTransfer|bitsadmin|certutil[^\n]{0,40}-urlcache|MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|URLDownloadToFile|\bcurl(?:\.exe)?\s|\bwget\s/i, 'téléchargement'],
  [/Invoke-Expression|\bExecute(?:Global)?\b|\beval\s*\(|Reflection\.Assembly\]::Load|\.EntryPoint\.Invoke|Add-Type\b/i, 'exécution de code chargé en mémoire'],
  [/Start-Process|WScript\.Shell|\.Run\s*\(|ShellExecute|Shell\.Application|\bShell\s*\(|rundll32|regsvr32|mshta|wscript|cscript|\bcmd(?:\.exe)?\s+\/[ck]/i, 'lancement de programme'],
  [/schtasks|\\CurrentVersion\\Run|New-Service|\bsc(?:\.exe)?\s+create|Startup\\|__EventFilter|CommandLineEventConsumer|Register-ScheduledTask/i, 'persistance'],
  [/Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|ExclusionPath|AmsiUtils|amsiInitFailed|-ExecutionPolicy\s+Bypass|\bbypass\b.*-nop|-W(?:indowStyle)?\s+Hidden|vssadmin\s+delete|wevtutil\s+cl|bcdedit/i, 'contournement des défenses'],
  [/VirtualAlloc|CreateThread|WriteProcessMemory|kernel32|GetProcAddress|Marshal\]::Copy/i, 'injection ou appel direct d’API Windows'],
  [/Get-Credential|mimikatz|sekurlsa|lsass|SAM\\|\\Login Data|\\Cookies|wallet\.dat/i, 'accès à des identifiants'],
  [/Compress-Archive|Invoke-RestMethod[^\n]{0,80}-Method\s+Post|UploadString|UploadFile|ftp:\/\//i, 'envoi de données'],
];

/** Désobscurcit un script et ses couches imbriquées (au plus 40), sans rien exécuter. */
export function deobfuscate(src: string, lang?: Lang): Deobf {
  const root = (lang ?? guessLang(src));
  const layers: Layer[] = [], seen = new Set<string>(), notes = new Set<string>();
  let passes = 0;
  const run = (text: string, l: Lang, depth: number): string => {
    if (text.length > MAX_LEN) notes.add(`texte de plus de 4 Mio : seuls les 4 premiers Mio sont désobscurcis`);
    let t = text.length > MAX_LEN ? text.slice(0, MAX_LEN) : text;
    const found: { kind: string; text: string }[] = [];
    for (let i = 0; i < MAX_PASSES; i++) {
      const next = PASS[l](t, (kind, x) => found.push({ kind, text: x }));
      passes++;
      if (next === t) break;
      if (i === MAX_PASSES - 1) notes.add(`${MAX_PASSES} passes au plus : le texte changeait encore`);
      t = next.length > MAX_LEN ? next.slice(0, MAX_LEN) : next;
    }
    for (const f of found) {
      if (seen.has(f.text) || f.text.trim().length < 8) continue;
      if (layers.length >= MAX_LAYERS) { notes.add(`${MAX_LAYERS} couches au plus : les suivantes ne sont pas déroulées`); continue; }
      seen.add(f.text);
      // Langage de la couche : imposé par son origine quand elle le dit, sinon deviné.
      const byKind: Record<string, Lang> = { Execute: 'vbscript', '-EncodedCommand': 'powershell', 'Invoke-Expression': 'powershell', 'flux compressé': 'powershell', 'powershell -Command': 'powershell', atob: 'javascript', eval: 'javascript' };
      const ll = byKind[f.kind] ?? guessLang(f.text, l === 'batch' && /powershell/i.test(f.text) ? 'powershell' : '');
      const entry: Layer = { kind: f.kind, lang: ll, text: f.text, depth: depth + 1 };
      layers.push(entry);
      entry.text = run(f.text, ll, depth + 1);
    }
    return t;
  };
  const text = run(src, root, 0);
  const all = [text, ...layers.map((q) => q.text)].join('\n');
  const behaviors = BEHAVIORS.filter(([re]) => re.test(all)).map(([, b]) => b);
  return { lang: root, text, layers, passes, behaviors, notes: [...notes] };
}
