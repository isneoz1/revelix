// Triage: cryptographic constants, packers, compilers, capabilities, secrets.
import type { Target } from '../core/session.ts';
import { packedOf } from '../archive/archive.ts';
import type { Packed } from '../formats/packed.ts';
import { entropy } from '../util/bin.ts';
import { plural } from '../util/cut.ts';
import { matcher, matchAt, firstPerRun, type Matcher } from '../util/scan.ts';

// [name, family, values, width] — width 1 = bytes, 2/4/8 = words (searched in both endiannesses)
type Cst = [string, string, string, 1 | 2 | 4 | 8];
export const CONSTANTS: Cst[] = [
  ['AES (S-box)', 'encryption', '637c777bf26b6fc53001672bfed7ab76', 1], ['AES (inverse S-box)', 'encryption', '52096ad53036a538bf40a39e81f3d7fb', 1], ['AES (Te0 table)', 'encryption', 'c66363a5 f87c7c84 ee777799 f67b7b8d', 4], ['AES (Td0 table)', 'encryption', '51f4a750 7e416553 1a17a4c3 3a275e96', 4], ['AES (Rcon)', 'encryption', '01000000 02000000 04000000 08000000 10000000 20000000', 4],
  ['DES (S-box)', 'encryption', '0e040d01020f0b08030a060c05090007', 1], ['DES (SP1 table)', 'encryption', '01010400 00000000 00010000 01010404', 4], ['DES (PC-1)', 'encryption', '39312921191109013a322a221a120a02', 1], ['Blowfish (P)', 'encryption', '243f6a88 85a308d3 13198a2e 03707344', 4], ['Blowfish (S)', 'encryption', 'd1310ba6 98dfb5ac 2ffd72db d01adfb7', 4], ['Twofish (q0)', 'encryption', 'a967b3e804fda3769a928078e4ddd138', 1], ['Camellia', 'encryption', '70822cecb327c0e5e4855735ea0cae41', 1], ['SM4', 'encryption', 'd690e9fecce13db716b614c228fb2c05', 1], ['CAST-128', 'encryption', '30fb40d4 9fa0ff0b 6beccd2f 3f258c7a', 4], ['RC2 (PITABLE)', 'encryption', 'd978f9c419ddb5ed28e9fd794aa0d89d', 1], ['GOST 28147 (S-box)', 'encryption', '040a09020d08000e060b010c070f0503', 1], ['IDEA/SEED (SS0)', 'encryption', '2989a1a8 05858184 16c6d2d4 13c3d3d0', 4], ['ARIA (S-box)', 'encryption', 'e24e54fc944ac2cc620d6a463c4d8bd1', 1], ['Kuznyechik', 'encryption', 'fceeddcf116e3116fbc4fada23c5044d'.slice(0, 16), 1],
  ['ChaCha20 / Salsa20 (256 bits)', 'encryption', Buffer.from('expand 32-byte k').toString('hex'), 1], ['ChaCha20 / Salsa20 (128 bits)', 'encryption', Buffer.from('expand 16-byte k').toString('hex'), 1],
  ['MD5 (T table)', 'hash', 'd76aa478 e8c7b756 242070db c1bdceee', 4], ['MD2', 'hash', '292e43c9a2d87c013d3654a1ecf00613', 1], ['MD4/MD5/SHA-1 (initial state)', 'hash', '67452301 efcdab89 98badcfe 10325476', 4], ['SHA-256 (K)', 'hash', '428a2f98 71374491 b5c0fbcf e9b5dba5', 4], ['SHA-256 (initial state)', 'hash', '6a09e667 bb67ae85 3c6ef372 a54ff53a', 4], ['SHA-224 (initial state)', 'hash', 'c1059ed8 367cd507 3070dd17 f70e5939', 4], ['SHA-512 (K)', 'hash', '428a2f98d728ae22 7137449123ef65cd b5c0fbcfec4d3b2f', 8], ['SHA-512 / BLAKE2b (initial state)', 'hash', '6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b', 8], ['SHA-384 (initial state)', 'hash', 'cbbb9d5dc1059ed8 629a292a367cd507', 8], ['SHA-3 / Keccak', 'hash', '0000000000000001 0000000000008082 800000000000808a', 8], ['BLAKE2 (sigma)', 'hash', '0e0a0408090f0d06010c00020b070503', 1], ['SM3', 'hash', '7380166f 4914b2b9 172442d7 da8a0600', 4], ['Whirlpool', 'hash', '1823c6e887b8014f36a6d2f5796f9152', 1], ['RIPEMD-160 (r)', 'hash', '000102030405060708090a0b0c0d0e0f07040d010a060f030c0009050 20e0b08'.replace(/ /g, '').slice(0, 64), 1],
  ['CRC-32', 'checksum', '00000000 77073096 ee0e612c 990951ba', 4], ['CRC-32 (non-reflected)', 'checksum', '00000000 04c11db7 09823b6e 0d4326d9', 4], ['CRC-32C', 'checksum', '00000000 f26b8303 e13b70f7 1350f3f4', 4], ['CRC-16 CCITT', 'checksum', '0000 1021 2042 3063 4084 50a5', 2], ['CRC-16 ARC', 'checksum', '0000 c0c1 c181 0140 c301 03c0', 2], ['CRC-64 ECMA', 'checksum', '0000000000000000 b32e4cbe03a75f6f f4843657a840a05b', 8],
  ['secp256k1 (generator)', 'public key', '79be667ef9dcbbac55a06295ce870b07', 1], ['secp256k1 (generator, little-endian)', 'public key', '9817f8165b81f259d928ce2ddbfc9b02', 1], ['P-256 (b)', 'public key', '5ac635d8aa3a93e7b3ebbd55769886bc', 1], ['P-256 (b, little-endian)', 'public key', '4b60d2273e3cce3bf6b053ccb0061d65', 1], ['P-384 (b)', 'public key', 'b3312fa7e23ee7e4988e056be3f82d19', 1], ['Ed25519 (d)', 'public key', '52036cee2b6ffe738cc740797779e898', 1], ['Ed25519 (d, little-endian)', 'public key', 'a3785913ca4deb75abd841414d0a7000', 1], ['Curve25519 (base)', 'public key', '0900000000000000000000000000000000000000000000000000000000000000', 1], ['RSA OID', 'public key', '2a864886f70d010101', 1], ['ECDSA P-256 OID', 'public key', '2a8648ce3d030107', 1],
  ['Base64', 'encoding', Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/').toString('hex'), 1], ['Base64 URL', 'encoding', Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_').toString('hex'), 1], ['Base32', 'encoding', Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567').toString('hex'), 1], ['Base58', 'encoding', Buffer.from('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz').toString('hex'), 1], ['Base85', 'encoding', Buffer.from('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~').toString('hex'), 1],
  ['Deflate (lengths)', 'compression', '0003 0004 0005 0006 0007 0008 0009 000a 000b 000d 000f 0011', 2], ['Deflate (order)', 'compression', '101112000807090606', 1].slice(0, 0) as any, ['Deflate (code order)', 'compression', '1011120008070906 0a050b040c030d020e010f'.replace(/ /g, ''), 1], ['zlib (inflate)', 'compression', Buffer.from('inflate 1.').toString('hex'), 1], ['zlib (deflate)', 'compression', Buffer.from('deflate 1.').toString('hex'), 1], ['Zstandard (accumulator)', 'compression', '0000 0001 0001 0001 0001 0002 0002 0002'.replace(/ /g, ''), 2].slice(0, 0) as any, ['LZMA', 'compression', Buffer.from('LZMA').toString('hex') + '00', 1].slice(0, 0) as any, ['Brotli (dictionary)', 'compression', Buffer.from('timedownlifeleftback').toString('hex'), 1],
  ['SipHash', 'hash', '736f6d6570736575 646f72616e646f6d', 8], ['Mersenne Twister', 'random number generation', '9908b0df', 4], ['Adler / xxHash32', 'hash', '9e3779b1', 4], ['MurmurHash3', 'hash', 'cc9e2d51', 4], ['FNV-1a', 'hash', '811c9dc5', 4], ['TEA / RC5 (constant)', 'encryption', '9e3779b9', 4], ['RC5 / RC6 (P32)', 'encryption', 'b7e15163', 4],
].filter((x) => x.length === 4) as Cst[];

export interface CryptoHit { name: string; family: string; off: number; addr: number; how: string; funcs: string[] }
export function findCrypto(x: Target): CryptoHit[] {
  const d = x.data, out: CryptoHit[] = [], p = x.isNative ? x.program : null;
  const find = (b: Buffer, name: string, family: string, how: string, weak: boolean) => {
    for (let i = d.indexOf(b), n = 0; i >= 0 && n < (weak ? 6 : 12); i = d.indexOf(b, i + 1), n++) {
      const addr = p ? p.fromFileOff(i) : -1, code = addr >= 0 && p!.isExec(addr);
      if (weak && !code) continue;
      const fs = new Set<string>();
      if (p && addr >= 0) { const an = x.analysis; if (code) { const f = an.containing(addr); if (f) fs.add(`${an.display(f)} ${p.fmt(f.addr)}`); else if (weak) continue; } else for (const r of an.xrefs.toRange(addr - 16, addr + 64)) { const f = an.containing(r.from); if (f) fs.add(`${an.display(f)} ${p.fmt(f.addr)}`); } }
      out.push({ name, family, off: i, addr, how, funcs: [...fs].slice(0, 8) });
    }
  };
  for (const [name, family, v, w] of CONSTANTS) {
    if (w === 1) { const b = Buffer.from(v.replace(/ /g, ''), 'hex'); if (b.length >= 6) find(b, name, family, 'byte table', false); continue; }
    const words = v.split(' '), be = Buffer.from(words.join(''), 'hex'), le = Buffer.concat(words.map((q) => Buffer.from(q, 'hex').reverse())), weak = words.length === 1;
    find(le, name, family, weak ? 'constant in the code' : 'little-endian table', weak);
    if (!weak && !be.equals(le)) find(be, name, family, 'big-endian table', false);
  }
  // State constants placed in the code (successive mov imm32)
  if (p) for (const [name, family, v, w] of CONSTANTS) { if (w !== 4 || v.split(' ').length < 4) continue; const l = v.split(' ').map((q) => Buffer.from(q, 'hex').reverse()); if (l.some((q) => q.every((z) => z === 0))) continue; const at = d.indexOf(l[0]); for (let i = at, n = 0; i >= 0 && n < 20; i = d.indexOf(l[0], i + 1), n++) { const a = p.fromFileOff(i); if (a < 0 || !p.isExec(a)) continue; const win = d.subarray(i, i + 400); if (l.slice(1, 4).every((q) => win.includes(q)) && !out.some((h) => h.name === name && Math.abs(h.off - i) < 500)) { const f = x.analysis.containing(a); out.push({ name, family, off: i, addr: a, how: 'constants in the code', funcs: f ? [`${x.analysis.display(f)} ${p.fmt(f.addr)}`] : [] }); break; } } }
  return out.sort((a, b) => a.off - b.off);
}

const SECT: [RegExp, string][] = [[/^UPX[0-9!]/, 'UPX'], [/^\.(aspack|adata)$/, 'ASPack'], [/^\.(vmp\d|vmp)$/i, 'VMProtect'], [/^\.themida|^\.winlice/i, 'Themida / WinLicense'], [/^\.MPRESS\d/, 'MPRESS'], [/^\.petite/, 'Petite'], [/^PEC2|^\.pec\d?/i, 'PECompact'], [/^\.enigma\d/, 'Enigma Protector'], [/^\.nsp\d/, 'NsPack'], [/^\.perplex/, 'Perplex'], [/^\.boom/, 'The Boomerang'], [/^\.ccg/, 'CCG'], [/^\.charmve|^\.pinclie/, 'PIN'], [/^\.neolite?/i, 'NeoLite'], [/^\.shrink\d/, 'Shrinker'], [/^\.svkp/, 'SVKP'], [/^\.taz/, 'PESpin'], [/^\.tsuarch|^\.tsustub/, 'TSULoader'], [/^\.wwp32/, 'WWPack'], [/^\.yP|^\.y0da/, 'Y0da'], [/^ProCrypt/, 'ProCrypt'], [/^\.RLPack/, 'RLPack'], [/^\.ndata$/, 'NSIS (installer)'], [/^\.(arch|xpdata|srdata)$/, 'Arxan / DRM'], [/^\.bind$/, 'SteamStub'], [/^\.denuv|^\.denu/i, 'Denuvo']];
const STR: [string, string][] = [['Nullsoft.NSIS', 'NSIS (installer)'], ['Inno Setup Setup Data', 'Inno Setup (installer)'], ['InstallShield', 'InstallShield'], ['WinRAR SFX', 'WinRAR (self-extracting)'], ['7-Zip SFX', '7-Zip (self-extracting)'], ['MEI\x0c\x0b\x0a\x0b\x0e', 'PyInstaller'], ['PyInstaller:', 'PyInstaller'], ['Py2ExeResource', 'py2exe'], ['Nuitka', 'Nuitka'], ['cx_Freeze', 'cx_Freeze'], ['AutoIt v3', 'AutoIt'], ['AU3!EA06', 'AutoIt'], ['AutoHotkey', 'AutoHotkey'], ['dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX', 'Electron'], ['ELECTRON_RUN_AS_NODE', 'Electron'], ['pkg/prelude/bootstrap', 'pkg (Node.js)'], ['NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1', 'Node.js (single executable)'], ['<nexe~~sentinel>', 'nexe (Node.js)'], ['>AUTOHOTKEY SCRIPT<', 'AutoHotkey'], ['.wixburn', 'WiX Burn (bundle installer)'], ['Bun v', 'Bun'], ['d3n0l4nd', 'Deno (deno compile)'], ['SDL_CreateWindow', 'SDL'], ['wxWidgets', 'wxWidgets'], ['gtk_window_new', 'GTK'], ['gtk_application_new', 'GTK'], ['lvrt.dll', 'LabVIEW (runtime engine)'], ['LabVIEW Run-Time', 'LabVIEW (runtime engine)'], ['__TAURI', 'Tauri'], ['.NET Reactor', '.NET Reactor'], ['ConfuserEx', 'ConfuserEx'], ['Dotfuscator', 'Dotfuscator'], ['SmartAssembly', 'SmartAssembly'], ['Themida', 'Themida'], ['VMProtect', 'VMProtect'], ['$Info: This file is packed with the UPX', 'UPX'], ['UPX!', 'UPX'], ['Obsidium', 'Obsidium'], ['launch4j', 'launch4j'], ['exe4j', 'exe4j'], ['JWrapper', 'JWrapper'], ['SquirrelTemp', 'Squirrel'], ['WiX Toolset', 'WiX'], ['Wise Installation', 'Wise'], ['Advanced Installer', 'Advanced Installer'], ['Qt5Core', 'Qt 5'], ['Qt6Core', 'Qt 6'], ['UnityPlayer', 'Unity'], ['UnrealEngine', 'Unreal Engine'], ['Godot Engine', 'Godot'], ['GameMaker', 'GameMaker'], ['libcocos2d', 'Cocos2d'], ['libflutter', 'Flutter'], ['libil2cpp', 'Unity IL2CPP'], ['libreactnative', 'React Native'], ['libmonodroid', 'Xamarin']];
// Names of the forms recognized structurally (src/formats/packed.ts), aligned with those of the textual hints
const PACKED_NAME: Record<string, string> = { '.NET single-file': '.NET single-file (apphost bundle)', 'Node.js SEA': 'Node.js (single executable)', Bun: 'Bun', pkg: 'pkg (Node.js)', nexe: 'nexe (Node.js)', AutoHotkey: 'AutoHotkey', AutoIt: 'AutoIt', 'Inno Setup': 'Inno Setup (installer)', 'WiX Burn': 'WiX Burn (bundle installer)', PS2EXE: 'PS2EXE (compiled PowerShell)' };
export function findPackers(x: Target): { name: string; hint: string }[] {
  const out = new Map<string, string>(), d = x.data, add = (n: string, i: string) => { if (!out.has(n)) out.set(n, i); };
  // Embedded application whose structure was read (safer than a found string): first
  if (/^(pe|elf|macho|dotnet)$/.test(x.ident.type)) {
    let pk: Packed | null = null;
    try { pk = packedOf(d, x.ident.type); } catch { /* damaged structure: the textual hints remain */ }
    if (pk && PACKED_NAME[pk.kind]) add(PACKED_NAME[pk.kind], `structure read: ${plural(pk.files.length, 'embedded file')}, extracted by unpack${pk.anomalies.length ? ` (${plural(pk.anomalies.length, 'anomaly', 'anomalies')})` : ''}`);
  }
  if (x.isNative) {
    const p = x.program, secs: any[] = p.pe?.sections ?? p.elf?.sections ?? p.macho?.sections ?? [];
    for (const s of secs) for (const [re, n] of SECT) if (re.test(s.name)) add(n, `section ${s.name}`);
    const hi = secs.filter((s) => (s.entropy ?? 0) > 7.2 && (s.rsize ?? s.size) > 20000 && !/rsrc|rodata|rdata|eh_frame|reloc/.test(s.name));
    if (hi.length && p.imports.length < 25 && p.pe) add('probable packer', `very high-entropy sections (${hi.map((s) => `${s.name} ${s.entropy}`).join(', ')}) and only ${plural(p.imports.length, 'import')}`);
    const ep = p.entry !== undefined ? p.seg(p.entry) : undefined;
    if (p.pe && ep && ep.w && ep.x) add('probable packer', `entry point in a writable section (${ep.name})`);
    if (p.pe && p.entry !== undefined) { const b = Buffer.from(p.read(p.entry, 16) ?? []); if (b[0] === 0x60 && (b[1] === 0xbe || b[1] === 0xe8)) add('probable packer', '“pushad” entry point'); }
    if (p.pe?.overlay && p.pe.overlay.size > 1024) add('data extended', `${plural(p.pe.overlay.size, 'byte')} after the last section`);
  }
  // An alphabetic marker must be a whole word (“MPRESS” in “COMPRESSED” is not MPRESS)
  const letter = (c: number | undefined) => c !== undefined && ((c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a));
  for (const [s, n] of STR) {
    const m = Buffer.from(s, 'latin1'), word = /^[A-Za-z]/.test(s) && /[A-Za-z]$/.test(s);
    let i = d.indexOf(m);
    for (let k = 0; i >= 0 && word && k < 32 && (letter(d[i - 1]) || letter(d[i + m.length])); k++) i = d.indexOf(m, i + 1);
    if (i >= 0 && !(word && (letter(d[i - 1]) || letter(d[i + m.length])))) add(n, `text “${s.replace(/[^\x20-\x7e]/g, '.')}” at 0x${i.toString(16)}`);
  }
  return [...out].map(([name, hint]) => ({ name, hint }));
}

/** Compiler and runtime environment. */
export function findCompilers(x: Target): { name: string; hint: string }[] {
  const out: { name: string; hint: string }[] = [], d = x.data, has = (s: string) => d.includes(Buffer.from(s, 'latin1'));
  if (!x.isNative) return out;
  const p = x.program, imps = new Set(p.imports.map((i) => i.lib.toLowerCase())), any = (re: RegExp) => [...imps].some((i) => re.test(i));
  if (p.pe) {
    const rich = p.pe.rich.map((r: any) => r.desc).filter((s: string) => /VS20/.test(s));
    if (rich.length) out.push({ name: `Microsoft Visual C++ (${[...new Set(rich.map((s: string) => s.match(/\(([^)]*)\)/)?.[1]))].join(', ')})`, hint: 'Rich header' });
    if (any(/^vcruntime|^msvcp|^api-ms-win-crt/)) out.push({ name: 'Visual C++ runtime', hint: 'vcruntime / UCRT imports' });
    if (any(/^mfc\d/)) out.push({ name: 'MFC', hint: 'mfc imports' });
    if (has('Borland') || has('Embarcadero')) out.push({ name: 'Delphi / C++Builder', hint: 'Borland / Embarcadero text' });
    if (any(/^msvbvm/)) out.push({ name: 'Visual Basic 6', hint: 'msvbvm import' });
    if (has('Mingw-w64') || has('mingw')) out.push({ name: 'MinGW', hint: 'mingw text' });
    if (has('Cygwin') || any(/cygwin/)) out.push({ name: 'Cygwin', hint: 'text or import' });
    out.push({ name: `linker ${p.pe.linker}`, hint: 'optional header' });
  }
  for (const c of p.elf?.comment ?? []) out.push({ name: c, hint: 'section .comment' });
  if (p.macho) out.push({ name: `SDK ${p.macho.sdk || '?'} (${p.macho.platform})`, hint: 'load command' });
  if (has('Go build ID: "') || has('\0.gopclntab\0')) out.push({ name: 'Go', hint: 'build ID or pclntab' });
  const r = d.toString('latin1', 0, Math.min(d.length, 64 << 20)).match(/rustc[ \/]?(?:version )?(\d+\.\d+\.\d+)|\/rustc\/([0-9a-f]{40})/);
  if (r) out.push({ name: `Rust${r[1] ? ' ' + r[1] : ''}`, hint: r[2] ? `/rustc/${r[2].slice(0, 12)} path` : 'rustc version' });
  if (has('__swift5_types') || has('swift5_type')) out.push({ name: 'Swift', hint: 'swift5 sections' });
  if (has('zig version') || has('panicOutOfBounds')) out.push({ name: 'Zig', hint: 'text' });
  if (has('nim.cfg') || has('@mNimMain') || has('NimMainModule')) out.push({ name: 'Nim', hint: 'NimMain symbols' });
  if (has('CRYSTAL_') && has('crystal')) out.push({ name: 'Crystal', hint: 'text' });
  if (has('GHC runtime') || has('stg_ap_')) out.push({ name: 'Haskell (GHC)', hint: 'runtime' });
  if (has('FreePascal') || has('FPC ')) out.push({ name: 'Free Pascal', hint: 'FPC text' });
  if (has('core.runtime') && has('object.d')) out.push({ name: 'D', hint: 'D runtime' });
  return out;
}

// Family → [description, API pattern, string pattern]
const CAP: [string, string, RegExp | null, RegExp | null][] = [
  ['network', 'network connections (sockets)', /^(socket|connect|WSASocket|WSAStartup|WSAConnect|getaddrinfo|gethostbyname|send|recv|sendto|recvfrom)(A|W)?$/, null], ['network', 'network listening (server)', /^(bind|listen|accept|WSAAccept|accept4)$/, null], ['network', 'HTTP (WinINet, WinHTTP, libcurl, NSURLSession)', /^(InternetOpen|InternetConnect|HttpOpenRequest|HttpSendRequest|WinHttpOpen|WinHttpConnect|WinHttpSendRequest|URLDownloadToFile|curl_easy_perform|curl_easy_init)/, /NSURLSession|CFHTTPMessage/], ['network', 'TLS', /^(SSL_connect|SSL_new|AcquireCredentialsHandle|InitializeSecurityContext|mbedtls_ssl|gnutls_)/, null], ['network', 'DNS', /^(DnsQuery|res_query|getnameinfo|ares_)/, null],
  ['files', 'file reading and writing', /^(CreateFile|ReadFile|WriteFile|fopen|fwrite|fread|open64?|NtCreateFile)(A|W|2)?$/, null], ['files', 'folder traversal', /^(FindFirstFile|FindNextFile|opendir|readdir|nftw|fts_open)/, null], ['files', 'deletion or move', /^(DeleteFile|MoveFile|RemoveDirectory|unlink|rename|SHFileOperation)/, null],
  ['registry', 'registry reading', /^(RegOpenKey|RegQueryValue|RegEnumKey)/, null], ['registry', 'registry writing', /^(RegSetValue|RegCreateKey|RegDeleteKey|RegDeleteValue)/, null], ['autostart', 'autostart key mentioned', null, /CurrentVersion\\\\?Run(Once)?\b/i], ['boot', 'Windows services', /^(CreateService|OpenSCManager|StartService|ChangeServiceConfig)/, null], ['boot', 'scheduled tasks', null, /schtasks|ITaskService|\/etc\/cron|systemd\/system|LaunchAgents/],
  ['process', 'process creation', /^(CreateProcess|ShellExecute|WinExec|system|popen|execv|execve|execl|posix_spawn|fork|vfork)/, null], ['process', 'process enumeration', /^(CreateToolhelp32Snapshot|Process32First|EnumProcesses|NtQuerySystemInformation)/, null], ['process', 'memory of another process', /^(OpenProcess(?!Token)|ReadProcessMemory|WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|QueueUserAPC|SetThreadContext|NtMapViewOfSection|ptrace|process_vm_readv|process_vm_writev|task_for_pid)/, null], ['process', 'tokens and privileges', /^(OpenProcessToken|AdjustTokenPrivileges|LookupPrivilegeValue|setuid|setresuid|cap_set_proc)/, null],
  ['memory', 'executable memory allocated or modified', /^(VirtualProtect|VirtualAlloc|NtProtectVirtualMemory|mprotect)(Ex)?$/, null], ['memory', 'file mapping', /^(CreateFileMapping|MapViewOfFile|mmap)/, null], ['loading', 'dynamic API resolution', /^(LoadLibrary|GetProcAddress|LdrLoadDll|LdrGetProcedureAddress|dlopen|dlsym)/, null],
  ['cryptography', 'encryption API', /^(Crypt(Encrypt|Decrypt|GenKey|AcquireContext|HashData|ProtectData|UnprotectData)|BCrypt|NCrypt|EVP_|AES_|RSA_|CCCrypt|SecKey|crypto_)/, null], ['cryptography', 'random number generation', /^(BCryptGenRandom|CryptGenRandom|RtlGenRandom|SystemFunction036|getrandom|arc4random|RAND_bytes)/, null], ['credentials', 'system secret store', /^(CredRead|CredEnumerate|CryptUnprotectData|SecItemCopyMatching|SecKeychain|LsaRetrievePrivateData)/, null],
  ['interface', 'windows and dialogs', /^(CreateWindow|DialogBox|MessageBox|XOpenDisplay|gtk_init|UIApplicationMain|NSApplicationMain)/, null], ['interface', 'screen capture', /^(BitBlt|PrintWindow|XGetImage|CGWindowListCreateImage|CGDisplayCreateImage)/, null], ['interface', 'keyboard and mouse (global observation)', /^(SetWindowsHookEx|GetAsyncKeyState|GetKeyState|RegisterRawInputDevices|CGEventTapCreate)/, null], ['interface', 'clipboard', /^(OpenClipboard|GetClipboardData|SetClipboardData)/, null], ['media', 'microphone, camera, sound', /^(waveInOpen|capCreateCaptureWindow|MFCreateDeviceSource|AVAudio|snd_pcm_open|IMMDeviceEnumerator)/, null],
  ['anti-analysis', 'debugger detection', /^(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString|DebugActiveProcess)/, null], ['anti-analysis', 'virtual machine detection (strings)', null, /VBoxGuest|VMware Tools|vmtoolsd|QEMU HARDDISK|Xen HVM|SbieDll/i], ['system', 'machine information', /^(GetSystemInfo|GetComputerName|GetUserName|GetVersionEx|GetVolumeInformation|GetAdaptersInfo|uname|sysinfo|sysctlbyname|gethostname)/, null], ['system', 'WMI / COM', /^(CoCreateInstance|CoInitialize)/, /ROOT\\\\?CIMV2|IWbemServices/i], ['system', 'reboot or shutdown', /^(ExitWindowsEx|InitiateSystemShutdown|reboot)/, null], ['synchronization', 'named mutex', /^(CreateMutex|OpenMutex)/, null], ['threads', 'threads of execution', /^(CreateThread|_beginthreadex|pthread_create|dispatch_async)/, null], ['data', 'SQLite', /^sqlite3_/, /SQLite format 3/], ['data', 'compression', /^(compress2?|uncompress|inflate|deflate|LZ4_|ZSTD_|RtlDecompressBuffer)/, null], ['driver', 'driver or device', /^(DeviceIoControl|IoCreateDevice|WdfDriverCreate|ioctl|KeStackAttachProcess)/, null], ['compute', 'GPU (OpenCL, CUDA, Vulkan, Direct3D)', /^(clCreateContext|cuInit|vkCreateInstance|D3D1[12]CreateDevice|MTLCreateSystemDefaultDevice)/, null],
];
/**
 * MITRE ATT&CK techniques that each capability betrays (static hints, not proof of malicious use).
 *  Only clear matches are kept: files, memory, threads, encryption or compression have none;
 *  injection and anti-debugging require APIs that sign them (see attackOf).
 */
const ATTACK: Record<string, string[]> = {
  'network connections (sockets)': ['T1095 Non-Application Layer Protocol'],
  'HTTP (WinINet, WinHTTP, libcurl, NSURLSession)': ['T1071.001 Application Layer Protocol: Web Protocols'],
  TLS: ['T1573.002 Encrypted Channel: Asymmetric Cryptography'],
  DNS: ['T1071.004 Application Layer Protocol: DNS'],
  'folder traversal': ['T1083 File and Directory Discovery'],
  'registry reading': ['T1012 Query Registry'],
  'registry writing': ['T1112 Modify Registry'],
  'autostart key mentioned': ['T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder'],
  'Windows services': ['T1543.003 Create or Modify System Process: Windows Service'],
  'process creation': ['T1106 Native API'],
  'process enumeration': ['T1057 Process Discovery'],
  'tokens and privileges': ['T1134 Access Token Manipulation'],
  'dynamic API resolution': ['T1129 Shared Modules'],
  'system secret store': ['T1555 Credentials from Password Stores'],
  'screen capture': ['T1113 Screen Capture'],
  'keyboard and mouse (global observation)': ['T1056.001 Input Capture: Keylogging'],
  'clipboard': ['T1115 Clipboard Data'],
  'microphone, camera, sound': ['T1123 Audio Capture', 'T1125 Video Capture'],
  'virtual machine detection (strings)': ['T1497.001 Virtualization/Sandbox Evasion: System Checks'],
  'machine information': ['T1082 System Information Discovery'],
  'reboot or shutdown': ['T1529 System Shutdown/Reboot'],
};
/** Techniques of a capability, refined by the hints when the same capability covers several mechanisms. */
export function attackOf(desc: string, apis: string[], texts: string[], all: Set<string>): string[] {
  const any = (re: RegExp) => apis.some((n) => re.test(n.replace(/^_+/, '')));
  const only = (re: RegExp, l: string[]) => (any(re) ? l : []);
  switch (desc) {
    // Reading the memory of another process is not injecting into it: code must be written or executed there
    case 'memory of another process': return [...only(/^(WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|QueueUserAPC|SetThreadContext|NtMapViewOfSection|process_vm_writev|task_for_pid)/, ['T1055 Process Injection']), ...only(/^ptrace$/, ['T1055.008 Process Injection: Ptrace System Calls'])];
    // IsDebuggerPresent and OutputDebugString come from the runtime library of almost every MSVC program
    case 'debugger detection': return only(/^(CheckRemoteDebuggerPresent|DebugActiveProcess)/, ['T1622 Debugger Evasion']);
    // GetKeyState is used by any interface (modifier keys); global observation goes through a hook or polling
    case 'keyboard and mouse (global observation)': return only(/^(SetWindowsHookEx|GetAsyncKeyState|CGEventTapCreate)/, ['T1056.001 Input Capture: Keylogging']);
    // BitBlt draws in any window; capture shows through PrintWindow, dedicated APIs, or BitBlt from the desktop
    case 'screen capture': return any(/^(PrintWindow|XGetImage|CGWindowListCreateImage|CGDisplayCreateImage)/) || (any(/^BitBlt$/) && all.has('GetDesktopWindow')) ? ['T1113 Screen Capture'] : [];
    // Writing to the clipboard is not collecting it
    case 'clipboard': return only(/^GetClipboardData$/, ['T1115 Clipboard Data']);
    // Opening the service manager or starting an existing service neither creates nor modifies a service
    case 'Windows services': return only(/^(CreateService|ChangeServiceConfig)/, ['T1543.003 Create or Modify System Process: Windows Service']);
    // Reading its token is not manipulating it
    case 'tokens and privileges': return only(/^(AdjustTokenPrivileges|setuid|setresuid|cap_set_proc)$/, ['T1134 Access Token Manipulation']);
  }
  if (desc === 'scheduled tasks') {
    const t = texts.join('\n'), l: string[] = [];
    if (/schtasks|ITaskService/i.test(t)) l.push('T1053.005 Scheduled Task/Job: Scheduled Task');
    if (/\/etc\/cron/i.test(t)) l.push('T1053.003 Scheduled Task/Job: Cron');
    if (/systemd\/system/i.test(t)) l.push('T1543.002 Create or Modify System Process: Systemd Service');
    if (/LaunchAgents/i.test(t)) l.push('T1543.001 Create or Modify System Process: Launch Agent');
    return l;
  }
  // COM alone is common; WMI is recognized by its namespaces (ROOT\CIMV2, IWbemServices)
  if (desc === 'WMI / COM') return texts.some((s) => /CIMV2|IWbem/i.test(s)) ? ['T1047 Windows Management Instrumentation'] : [];
  return ATTACK[desc] ?? [];
}
const capped = (l: string[], n: number) => (l.length > n ? [...l.slice(0, n), `… ${l.length} in total`] : l);
export function capabilities(x: Target): { family: string; capability: string; attack: string[]; signals: string[]; functions: string[] }[] {
  if (!x.isNative) return [];
  const p = x.program, an = x.analysis, out: any[] = [], strs = x.strings.list, all = new Set(p.imports.map((i) => i.name.replace(/^_+/, '')));
  for (const [fam, desc, api, str] of CAP) {
    const hits = api ? p.imports.filter((i) => api.test(i.name.replace(/^_+/, ''))) : [], fs = new Set<string>();
    for (const h of hits) { const tg = [h.addr, ...an.list.filter((f) => f.isImport && f.name === h.name).map((f) => f.addr)].filter(Boolean); for (const t of tg) for (const r of an.xrefs.toRange(t)) { const f = an.containing(r.from); if (f && !f.isImport) fs.add(an.display(f)); } }
    const st = str ? strs.filter((s) => str.test(s.text)) : [];
    if (hits.length || st.length) {
      const names = [...new Set(hits.map((h) => h.name))];
      out.push({ family: fam, capability: desc, attack: attackOf(desc, names, st.map((s) => s.text), all), signals: [...capped(names, 8), ...capped(st.map((s) => JSON.stringify(s.text.slice(0, 60))), 4)], functions: capped([...fs], 8) });
    }
  }
  return out;
}
/** Distinct ATT&CK techniques, sorted by identifier. */
export const attackSummary = (caps: { attack: string[] }[]) => [...new Set(caps.flatMap((k) => k.attack))].sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));

const URL_AUTH = /:\/\/[^\s:@/]{1,60}:[^\s:@/]{3,80}@[\w.-]+/y;
const wordCharAt = (t: string, i: number) => i >= 0 && /\w/.test(t[i]);
/**
 * A URL with a user and a password, as /\b[a-z][a-z0-9+.-]{2,}:\/\/[^\s:@/]{1,60}:[^\s:@/]{3,80}@[\w.-]+/i finds it,
 * in linear time: the scheme is the end of the run of [a-z0-9+.-] before a "://", from its first letter on a word
 * boundary (each run is walked once).
 */
export function urlWithPassword(t: string): RegExpMatchArray | null {
  for (let c = t.indexOf('://'); c >= 0; c = t.indexOf('://', c + 1)) {
    let a = c;
    while (a > 0 && /[a-z0-9+.-]/i.test(t[a - 1])) a--;
    let p = a;
    while (p <= c - 3 && !(/[a-z]/i.test(t[p]) && !wordCharAt(t, p - 1))) p++;
    if (p > c - 3) continue;
    URL_AUTH.lastIndex = c;
    const r = URL_AUTH.exec(t);
    if (r) return matchAt(t, p, t.slice(p, c) + r[0]);
  }
  return null;
}
const SECRETS: [string, Matcher][] = [
  ['PEM private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/], ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/], ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/], ['GitHub token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/], ['GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}\b/], ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/], ['Slack webhook', /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/], ['Stripe key', /\b[sr]k_live_[A-Za-z0-9]{20,}\b/], ['Twilio key', /\bSK[0-9a-f]{32}\b/], ['SendGrid key', /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/], ['JWT token', matcher((t) => firstPerRun(t, /\beyJ/g, /[\w-]*/y, /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/y))], ['Discord token', /\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27,}\b/], ['Telegram token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/], ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/], ['PyPI token', /\bpypi-[A-Za-z0-9_-]{50,}\b/], ['OpenAI / Anthropic key', /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b/], ['Azure Storage key', /AccountKey=[A-Za-z0-9+/=]{60,}/], ['URL with a password', matcher(urlWithPassword)], ['plaintext password', /\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*["']?[^\s"'&;<>{}$%]{8,80}/i], ['Firebase URL', /(?<![\w-])[\w-]+\.firebaseio\.com/],
];
export function findSecrets(list: Iterable<{ text: string; where: string }>): { kind: string; value: string; position: string }[] {
  const out: { kind: string; value: string; position: string }[] = [], seen = new Set<string>();
  let more = 0;
  for (const s of list) for (const [g, re] of SECRETS) { const m = s.text.match(re); if (!m || seen.has(g + m[0])) continue; if (g === 'plaintext password' && /(%s|\{\}|null|undefined|true|false|required|invalid|example|placeholder)/i.test(m[0])) continue; seen.add(g + m[0]); const v = m[0]; if (out.length >= 500) { more++; continue; } out.push({ kind: g, value: v.length > 14 && !/BEGIN|firebase/.test(v) ? `${v.slice(0, 8)}…${v.slice(-3)} (${plural(v.length, 'character')})` : v, position: s.where }); }
  if (more) out.push({ kind: 'note', value: `${more} more secrets found, not listed (the first 500 are)`, position: '' });
  return out;
}
export const sectionEntropy = (b: Uint8Array) => entropy(b);
