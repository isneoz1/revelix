// Triage : constantes cryptographiques, empaqueteurs, compilateurs, capacités, secrets.
import type { Target } from '../core/session.ts';
import { packedOf } from '../archive/archive.ts';
import type { Packed } from '../formats/packed.ts';
import { entropy } from '../util/bin.ts';

// [nom, famille, valeurs, largeur] — largeur 1 = octets, 2/4/8 = mots (cherchés dans les deux boutismes)
type Cst = [string, string, string, 1 | 2 | 4 | 8];
export const CONSTANTS: Cst[] = [
  ['AES (S-box)', 'chiffrement', '637c777bf26b6fc53001672bfed7ab76', 1], ['AES (S-box inverse)', 'chiffrement', '52096ad53036a538bf40a39e81f3d7fb', 1], ['AES (table Te0)', 'chiffrement', 'c66363a5 f87c7c84 ee777799 f67b7b8d', 4], ['AES (table Td0)', 'chiffrement', '51f4a750 7e416553 1a17a4c3 3a275e96', 4], ['AES (Rcon)', 'chiffrement', '01000000 02000000 04000000 08000000 10000000 20000000', 4],
  ['DES (S-box)', 'chiffrement', '0e040d01020f0b08030a060c05090007', 1], ['DES (table SP1)', 'chiffrement', '01010400 00000000 00010000 01010404', 4], ['DES (PC-1)', 'chiffrement', '39312921191109013a322a221a120a02', 1], ['Blowfish (P)', 'chiffrement', '243f6a88 85a308d3 13198a2e 03707344', 4], ['Blowfish (S)', 'chiffrement', 'd1310ba6 98dfb5ac 2ffd72db d01adfb7', 4], ['Twofish (q0)', 'chiffrement', 'a967b3e804fda3769a928078e4ddd138', 1], ['Camellia', 'chiffrement', '70822cecb327c0e5e4855735ea0cae41', 1], ['SM4', 'chiffrement', 'd690e9fecce13db716b614c228fb2c05', 1], ['CAST-128', 'chiffrement', '30fb40d4 9fa0ff0b 6beccd2f 3f258c7a', 4], ['RC2 (PITABLE)', 'chiffrement', 'd978f9c419ddb5ed28e9fd794aa0d89d', 1], ['GOST 28147 (S-box)', 'chiffrement', '040a09020d08000e060b010c070f0503', 1], ['IDEA/SEED (SS0)', 'chiffrement', '2989a1a8 05858184 16c6d2d4 13c3d3d0', 4], ['ARIA (S-box)', 'chiffrement', 'e24e54fc944ac2cc620d6a463c4d8bd1', 1], ['Kuznyechik', 'chiffrement', 'fceeddcf116e3116fbc4fada23c5044d'.slice(0, 16), 1],
  ['ChaCha20 / Salsa20 (256 bits)', 'chiffrement', Buffer.from('expand 32-byte k').toString('hex'), 1], ['ChaCha20 / Salsa20 (128 bits)', 'chiffrement', Buffer.from('expand 16-byte k').toString('hex'), 1],
  ['MD5 (table T)', 'empreinte', 'd76aa478 e8c7b756 242070db c1bdceee', 4], ['MD2', 'empreinte', '292e43c9a2d87c013d3654a1ecf00613', 1], ['MD4/MD5/SHA-1 (état initial)', 'empreinte', '67452301 efcdab89 98badcfe 10325476', 4], ['SHA-256 (K)', 'empreinte', '428a2f98 71374491 b5c0fbcf e9b5dba5', 4], ['SHA-256 (état initial)', 'empreinte', '6a09e667 bb67ae85 3c6ef372 a54ff53a', 4], ['SHA-224 (état initial)', 'empreinte', 'c1059ed8 367cd507 3070dd17 f70e5939', 4], ['SHA-512 (K)', 'empreinte', '428a2f98d728ae22 7137449123ef65cd b5c0fbcfec4d3b2f', 8], ['SHA-512 / BLAKE2b (état initial)', 'empreinte', '6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b', 8], ['SHA-384 (état initial)', 'empreinte', 'cbbb9d5dc1059ed8 629a292a367cd507', 8], ['SHA-3 / Keccak', 'empreinte', '0000000000000001 0000000000008082 800000000000808a', 8], ['BLAKE2 (sigma)', 'empreinte', '0e0a0408090f0d06010c00020b070503', 1], ['SM3', 'empreinte', '7380166f 4914b2b9 172442d7 da8a0600', 4], ['Whirlpool', 'empreinte', '1823c6e887b8014f36a6d2f5796f9152', 1], ['RIPEMD-160 (r)', 'empreinte', '000102030405060708090a0b0c0d0e0f07040d010a060f030c0009050 20e0b08'.replace(/ /g, '').slice(0, 64), 1],
  ['CRC-32', 'contrôle', '00000000 77073096 ee0e612c 990951ba', 4], ['CRC-32 (non réfléchi)', 'contrôle', '00000000 04c11db7 09823b6e 0d4326d9', 4], ['CRC-32C', 'contrôle', '00000000 f26b8303 e13b70f7 1350f3f4', 4], ['CRC-16 CCITT', 'contrôle', '0000 1021 2042 3063 4084 50a5', 2], ['CRC-16 ARC', 'contrôle', '0000 c0c1 c181 0140 c301 03c0', 2], ['CRC-64 ECMA', 'contrôle', '0000000000000000 b32e4cbe03a75f6f f4843657a840a05b', 8],
  ['secp256k1 (générateur)', 'clé publique', '79be667ef9dcbbac55a06295ce870b07', 1], ['secp256k1 (générateur, petit-boutiste)', 'clé publique', '9817f8165b81f259d928ce2ddbfc9b02', 1], ['P-256 (b)', 'clé publique', '5ac635d8aa3a93e7b3ebbd55769886bc', 1], ['P-256 (b, petit-boutiste)', 'clé publique', '4b60d2273e3cce3bf6b053ccb0061d65', 1], ['P-384 (b)', 'clé publique', 'b3312fa7e23ee7e4988e056be3f82d19', 1], ['Ed25519 (d)', 'clé publique', '52036cee2b6ffe738cc740797779e898', 1], ['Ed25519 (d, petit-boutiste)', 'clé publique', 'a3785913ca4deb75abd841414d0a7000', 1], ['Courbe 25519 (base)', 'clé publique', '0900000000000000000000000000000000000000000000000000000000000000', 1], ['OID RSA', 'clé publique', '2a864886f70d010101', 1], ['OID ECDSA P-256', 'clé publique', '2a8648ce3d030107', 1],
  ['Base64', 'codage', Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/').toString('hex'), 1], ['Base64 URL', 'codage', Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_').toString('hex'), 1], ['Base32', 'codage', Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567').toString('hex'), 1], ['Base58', 'codage', Buffer.from('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz').toString('hex'), 1], ['Base85', 'codage', Buffer.from('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~').toString('hex'), 1],
  ['Deflate (longueurs)', 'compression', '0003 0004 0005 0006 0007 0008 0009 000a 000b 000d 000f 0011', 2], ['Deflate (ordre)', 'compression', '101112000807090606', 1].slice(0, 0) as any, ['Deflate (ordre des codes)', 'compression', '1011120008070906 0a050b040c030d020e010f'.replace(/ /g, ''), 1], ['zlib (inflate)', 'compression', Buffer.from('inflate 1.').toString('hex'), 1], ['zlib (deflate)', 'compression', Buffer.from('deflate 1.').toString('hex'), 1], ['Zstandard (accumulateur)', 'compression', '0000 0001 0001 0001 0001 0002 0002 0002'.replace(/ /g, ''), 2].slice(0, 0) as any, ['LZMA', 'compression', Buffer.from('LZMA').toString('hex') + '00', 1].slice(0, 0) as any, ['Brotli (dictionnaire)', 'compression', Buffer.from('timedownlifeleftback').toString('hex'), 1],
  ['SipHash', 'empreinte', '736f6d6570736575 646f72616e646f6d', 8], ['Mersenne Twister', 'aléa', '9908b0df', 4], ['Adler / xxHash32', 'empreinte', '9e3779b1', 4], ['MurmurHash3', 'empreinte', 'cc9e2d51', 4], ['FNV-1a', 'empreinte', '811c9dc5', 4], ['TEA / RC5 (constante)', 'chiffrement', '9e3779b9', 4], ['RC5 / RC6 (P32)', 'chiffrement', 'b7e15163', 4],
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
    if (w === 1) { const b = Buffer.from(v.replace(/ /g, ''), 'hex'); if (b.length >= 6) find(b, name, family, 'table d’octets', false); continue; }
    const words = v.split(' '), be = Buffer.from(words.join(''), 'hex'), le = Buffer.concat(words.map((q) => Buffer.from(q, 'hex').reverse())), weak = words.length === 1;
    find(le, name, family, weak ? 'constante dans le code' : 'table petit-boutiste', weak);
    if (!weak && !be.equals(le)) find(be, name, family, 'table gros-boutiste', false);
  }
  // Constantes d'état placées dans le code (mov imm32 successifs)
  if (p) for (const [name, family, v, w] of CONSTANTS) { if (w !== 4 || v.split(' ').length < 4) continue; const l = v.split(' ').map((q) => Buffer.from(q, 'hex').reverse()); if (l.some((q) => q.every((z) => z === 0))) continue; const at = d.indexOf(l[0]); for (let i = at, n = 0; i >= 0 && n < 20; i = d.indexOf(l[0], i + 1), n++) { const a = p.fromFileOff(i); if (a < 0 || !p.isExec(a)) continue; const win = d.subarray(i, i + 400); if (l.slice(1, 4).every((q) => win.includes(q)) && !out.some((h) => h.name === name && Math.abs(h.off - i) < 500)) { const f = x.analysis.containing(a); out.push({ name, family, off: i, addr: a, how: 'constantes dans le code', funcs: f ? [`${x.analysis.display(f)} ${p.fmt(f.addr)}`] : [] }); break; } } }
  return out.sort((a, b) => a.off - b.off);
}

const SECT: [RegExp, string][] = [[/^UPX[0-9!]/, 'UPX'], [/^\.(aspack|adata)$/, 'ASPack'], [/^\.(vmp\d|vmp)$/i, 'VMProtect'], [/^\.themida|^\.winlice/i, 'Themida / WinLicense'], [/^\.MPRESS\d/, 'MPRESS'], [/^\.petite/, 'Petite'], [/^PEC2|^\.pec\d?/i, 'PECompact'], [/^\.enigma\d/, 'Enigma Protector'], [/^\.nsp\d/, 'NsPack'], [/^\.perplex/, 'Perplex'], [/^\.boom/, 'The Boomerang'], [/^\.ccg/, 'CCG'], [/^\.charmve|^\.pinclie/, 'PIN'], [/^\.neolite?/i, 'NeoLite'], [/^\.shrink\d/, 'Shrinker'], [/^\.svkp/, 'SVKP'], [/^\.taz/, 'PESpin'], [/^\.tsuarch|^\.tsustub/, 'TSULoader'], [/^\.wwp32/, 'WWPack'], [/^\.yP|^\.y0da/, 'Y0da'], [/^ProCrypt/, 'ProCrypt'], [/^\.RLPack/, 'RLPack'], [/^\.ndata$/, 'NSIS (installeur)'], [/^\.(arch|xpdata|srdata)$/, 'Arxan / DRM'], [/^\.bind$/, 'SteamStub'], [/^\.denuv|^\.denu/i, 'Denuvo']];
const STR: [string, string][] = [['Nullsoft.NSIS', 'NSIS (installeur)'], ['Inno Setup Setup Data', 'Inno Setup (installeur)'], ['InstallShield', 'InstallShield'], ['WinRAR SFX', 'WinRAR (auto-extractible)'], ['7-Zip SFX', '7-Zip (auto-extractible)'], ['MEI\x0c\x0b\x0a\x0b\x0e', 'PyInstaller'], ['PyInstaller:', 'PyInstaller'], ['Py2ExeResource', 'py2exe'], ['Nuitka', 'Nuitka'], ['cx_Freeze', 'cx_Freeze'], ['AutoIt v3', 'AutoIt'], ['AU3!EA06', 'AutoIt'], ['AutoHotkey', 'AutoHotkey'], ['dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX', 'Electron'], ['ELECTRON_RUN_AS_NODE', 'Electron'], ['pkg/prelude/bootstrap', 'pkg (Node.js)'], ['NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1', 'Node.js (exécutable unique)'], ['<nexe~~sentinel>', 'nexe (Node.js)'], ['>AUTOHOTKEY SCRIPT<', 'AutoHotkey'], ['.wixburn', 'WiX Burn (installeur groupé)'], ['Bun v', 'Bun'], ['d3n0l4nd', 'Deno (deno compile)'], ['SDL_CreateWindow', 'SDL'], ['wxWidgets', 'wxWidgets'], ['gtk_window_new', 'GTK'], ['gtk_application_new', 'GTK'], ['lvrt.dll', 'LabVIEW (moteur d’exécution)'], ['LabVIEW Run-Time', 'LabVIEW (moteur d’exécution)'], ['__TAURI', 'Tauri'], ['.NET Reactor', '.NET Reactor'], ['ConfuserEx', 'ConfuserEx'], ['Dotfuscator', 'Dotfuscator'], ['SmartAssembly', 'SmartAssembly'], ['Themida', 'Themida'], ['VMProtect', 'VMProtect'], ['$Info: This file is packed with the UPX', 'UPX'], ['UPX!', 'UPX'], ['Obsidium', 'Obsidium'], ['launch4j', 'launch4j'], ['exe4j', 'exe4j'], ['JWrapper', 'JWrapper'], ['SquirrelTemp', 'Squirrel'], ['WiX Toolset', 'WiX'], ['Wise Installation', 'Wise'], ['Advanced Installer', 'Advanced Installer'], ['Qt5Core', 'Qt 5'], ['Qt6Core', 'Qt 6'], ['UnityPlayer', 'Unity'], ['UnrealEngine', 'Unreal Engine'], ['Godot Engine', 'Godot'], ['GameMaker', 'GameMaker'], ['libcocos2d', 'Cocos2d'], ['libflutter', 'Flutter'], ['libil2cpp', 'Unity IL2CPP'], ['libreactnative', 'React Native'], ['libmonodroid', 'Xamarin']];
// Noms des formes reconnues structurellement (src/formats/packed.ts), alignés sur ceux des indices textuels
const PACKED_NAME: Record<string, string> = { '.NET single-file': '.NET single-file (lot apphost)', 'Node.js SEA': 'Node.js (exécutable unique)', Bun: 'Bun', pkg: 'pkg (Node.js)', nexe: 'nexe (Node.js)', AutoHotkey: 'AutoHotkey', AutoIt: 'AutoIt', 'Inno Setup': 'Inno Setup (installeur)', 'WiX Burn': 'WiX Burn (installeur groupé)', Delphi: 'Delphi (formulaires DFM)', PS2EXE: 'PS2EXE (PowerShell compilé)' };
export function findPackers(x: Target): { nom: string; indice: string }[] {
  const out = new Map<string, string>(), d = x.data, add = (n: string, i: string) => { if (!out.has(n)) out.set(n, i); };
  // Application emportée dont la structure a été lue (plus sûr qu'une chaîne trouvée) : en premier
  if (/^(pe|elf|macho|dotnet)$/.test(x.ident.type)) {
    let pk: Packed | null = null;
    try { pk = packedOf(d, x.ident.type); } catch { /* structure abîmée : restent les indices textuels */ }
    if (pk && PACKED_NAME[pk.kind]) add(PACKED_NAME[pk.kind], `structure lue : ${pk.files.length} fichier(s) emporté(s), extraits par unpack${pk.anomalies.length ? ` (${pk.anomalies.length} anomalie(s))` : ''}`);
  }
  if (x.isNative) {
    const p = x.program, secs: any[] = p.pe?.sections ?? p.elf?.sections ?? p.macho?.sections ?? [];
    for (const s of secs) for (const [re, n] of SECT) if (re.test(s.name)) add(n, `section ${s.name}`);
    const hi = secs.filter((s) => (s.entropy ?? 0) > 7.2 && (s.rsize ?? s.size) > 20000 && !/rsrc|rodata|rdata|eh_frame|reloc/.test(s.name));
    if (hi.length && p.imports.length < 25 && p.pe) add('empaqueteur probable', `sections très entropiques (${hi.map((s) => `${s.name} ${s.entropy}`).join(', ')}) et ${p.imports.length} imports seulement`);
    const ep = p.entry !== undefined ? p.seg(p.entry) : undefined;
    if (p.pe && ep && ep.w && ep.x) add('empaqueteur probable', `point d’entrée dans une section modifiable (${ep.name})`);
    if (p.pe && p.entry !== undefined) { const b = Buffer.from(p.read(p.entry, 16) ?? []); if (b[0] === 0x60 && (b[1] === 0xbe || b[1] === 0xe8)) add('empaqueteur probable', 'point d’entrée « pushad »'); }
    if (p.pe?.overlay && p.pe.overlay.size > 1024) add('données ajoutées', `${p.pe.overlay.size} octets après la dernière section`);
  }
  // Un marqueur alphabétique doit être un mot entier (« MPRESS » dans « COMPRESSED » n'est pas MPRESS)
  const letter = (c: number | undefined) => c !== undefined && ((c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a));
  for (const [s, n] of STR) {
    const m = Buffer.from(s, 'latin1'), word = /^[A-Za-z]/.test(s) && /[A-Za-z]$/.test(s);
    let i = d.indexOf(m);
    for (let k = 0; i >= 0 && word && k < 32 && (letter(d[i - 1]) || letter(d[i + m.length])); k++) i = d.indexOf(m, i + 1);
    if (i >= 0 && !(word && (letter(d[i - 1]) || letter(d[i + m.length])))) add(n, `texte « ${s.replace(/[^\x20-\x7e]/g, '.')} » à 0x${i.toString(16)}`);
  }
  return [...out].map(([nom, indice]) => ({ nom, indice }));
}

/** Compilateur et environnement d'exécution. */
export function findCompilers(x: Target): { nom: string; indice: string }[] {
  const out: { nom: string; indice: string }[] = [], d = x.data, has = (s: string) => d.includes(Buffer.from(s, 'latin1'));
  if (!x.isNative) return out;
  const p = x.program, imps = new Set(p.imports.map((i) => i.lib.toLowerCase())), any = (re: RegExp) => [...imps].some((i) => re.test(i));
  if (p.pe) {
    const rich = p.pe.rich.map((r: any) => r.desc).filter((s: string) => /VS20/.test(s));
    if (rich.length) out.push({ nom: `Microsoft Visual C++ (${[...new Set(rich.map((s: string) => s.match(/\(([^)]*)\)/)?.[1]))].join(', ')})`, indice: 'en-tête Rich' });
    if (any(/^vcruntime|^msvcp|^api-ms-win-crt/)) out.push({ nom: 'runtime Visual C++', indice: 'imports vcruntime / UCRT' });
    if (any(/^mfc\d/)) out.push({ nom: 'MFC', indice: 'imports mfc' });
    if (has('Borland') || has('Embarcadero')) out.push({ nom: 'Delphi / C++Builder', indice: 'texte Borland / Embarcadero' });
    if (any(/^msvbvm/)) out.push({ nom: 'Visual Basic 6', indice: 'import msvbvm' });
    if (has('Mingw-w64') || has('mingw')) out.push({ nom: 'MinGW', indice: 'texte mingw' });
    if (has('Cygwin') || any(/cygwin/)) out.push({ nom: 'Cygwin', indice: 'texte ou import' });
    out.push({ nom: `éditeur de liens ${p.pe.linker}`, indice: 'en-tête facultatif' });
  }
  for (const c of p.elf?.comment ?? []) out.push({ nom: c, indice: 'section .comment' });
  if (p.macho) out.push({ nom: `SDK ${p.macho.sdk || '?'} (${p.macho.platform})`, indice: 'commande de chargement' });
  if (has('Go build ID: "') || has('\0.gopclntab\0')) out.push({ nom: 'Go', indice: 'identifiant de construction ou pclntab' });
  const r = d.toString('latin1', 0, Math.min(d.length, 64 << 20)).match(/rustc[ \/]?(?:version )?(\d+\.\d+\.\d+)|\/rustc\/([0-9a-f]{40})/);
  if (r) out.push({ nom: `Rust${r[1] ? ' ' + r[1] : ''}`, indice: r[2] ? `chemin /rustc/${r[2].slice(0, 12)}` : 'version de rustc' });
  if (has('__swift5_types') || has('swift5_type')) out.push({ nom: 'Swift', indice: 'sections swift5' });
  if (has('zig version') || has('panicOutOfBounds')) out.push({ nom: 'Zig', indice: 'texte' });
  if (has('nim.cfg') || has('@mNimMain') || has('NimMainModule')) out.push({ nom: 'Nim', indice: 'symboles NimMain' });
  if (has('CRYSTAL_') && has('crystal')) out.push({ nom: 'Crystal', indice: 'texte' });
  if (has('GHC runtime') || has('stg_ap_')) out.push({ nom: 'Haskell (GHC)', indice: 'runtime' });
  if (has('FreePascal') || has('FPC ')) out.push({ nom: 'Free Pascal', indice: 'texte FPC' });
  if (has('core.runtime') && has('object.d')) out.push({ nom: 'D', indice: 'runtime D' });
  return out;
}

// Famille → [description, motif d'API, motif de chaîne]
const CAP: [string, string, RegExp | null, RegExp | null][] = [
  ['réseau', 'connexions réseau (sockets)', /^(socket|connect|WSASocket|WSAStartup|WSAConnect|getaddrinfo|gethostbyname|send|recv|sendto|recvfrom)(A|W)?$/, null], ['réseau', 'écoute réseau (serveur)', /^(bind|listen|accept|WSAAccept|accept4)$/, null], ['réseau', 'HTTP (WinINet, WinHTTP, libcurl, NSURLSession)', /^(InternetOpen|InternetConnect|HttpOpenRequest|HttpSendRequest|WinHttpOpen|WinHttpConnect|WinHttpSendRequest|URLDownloadToFile|curl_easy_perform|curl_easy_init)/, /NSURLSession|CFHTTPMessage/], ['réseau', 'TLS', /^(SSL_connect|SSL_new|AcquireCredentialsHandle|InitializeSecurityContext|mbedtls_ssl|gnutls_)/, null], ['réseau', 'DNS', /^(DnsQuery|res_query|getnameinfo|ares_)/, null],
  ['fichiers', 'lecture et écriture de fichiers', /^(CreateFile|ReadFile|WriteFile|fopen|fwrite|fread|open64?|NtCreateFile)(A|W|2)?$/, null], ['fichiers', 'parcours de dossiers', /^(FindFirstFile|FindNextFile|opendir|readdir|nftw|fts_open)/, null], ['fichiers', 'suppression ou déplacement', /^(DeleteFile|MoveFile|RemoveDirectory|unlink|rename|SHFileOperation)/, null],
  ['registre', 'lecture du registre', /^(RegOpenKey|RegQueryValue|RegEnumKey)/, null], ['registre', 'écriture du registre', /^(RegSetValue|RegCreateKey|RegDeleteKey|RegDeleteValue)/, null], ['démarrage', 'clé de démarrage automatique citée', null, /CurrentVersion\\\\?Run(Once)?\b/i], ['démarrage', 'services Windows', /^(CreateService|OpenSCManager|StartService|ChangeServiceConfig)/, null], ['démarrage', 'tâches planifiées', null, /schtasks|ITaskService|\/etc\/cron|systemd\/system|LaunchAgents/],
  ['processus', 'création de processus', /^(CreateProcess|ShellExecute|WinExec|system|popen|execv|execve|execl|posix_spawn|fork|vfork)/, null], ['processus', 'énumération de processus', /^(CreateToolhelp32Snapshot|Process32First|EnumProcesses|NtQuerySystemInformation)/, null], ['processus', 'mémoire d’un autre processus', /^(OpenProcess(?!Token)|ReadProcessMemory|WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|QueueUserAPC|SetThreadContext|NtMapViewOfSection|ptrace|process_vm_readv|process_vm_writev|task_for_pid)/, null], ['processus', 'jetons et privilèges', /^(OpenProcessToken|AdjustTokenPrivileges|LookupPrivilegeValue|setuid|setresuid|cap_set_proc)/, null],
  ['mémoire', 'mémoire exécutable allouée ou modifiée', /^(VirtualProtect|VirtualAlloc|NtProtectVirtualMemory|mprotect)(Ex)?$/, null], ['mémoire', 'projection de fichiers', /^(CreateFileMapping|MapViewOfFile|mmap)/, null], ['chargement', 'résolution dynamique d’API', /^(LoadLibrary|GetProcAddress|LdrLoadDll|LdrGetProcedureAddress|dlopen|dlsym)/, null],
  ['cryptographie', 'API de chiffrement', /^(Crypt(Encrypt|Decrypt|GenKey|AcquireContext|HashData|ProtectData|UnprotectData)|BCrypt|NCrypt|EVP_|AES_|RSA_|CCCrypt|SecKey|crypto_)/, null], ['cryptographie', 'aléa', /^(BCryptGenRandom|CryptGenRandom|RtlGenRandom|SystemFunction036|getrandom|arc4random|RAND_bytes)/, null], ['identifiants', 'magasin de secrets du système', /^(CredRead|CredEnumerate|CryptUnprotectData|SecItemCopyMatching|SecKeychain|LsaRetrievePrivateData)/, null],
  ['interface', 'fenêtres et dialogues', /^(CreateWindow|DialogBox|MessageBox|XOpenDisplay|gtk_init|UIApplicationMain|NSApplicationMain)/, null], ['interface', 'capture d’écran', /^(BitBlt|PrintWindow|XGetImage|CGWindowListCreateImage|CGDisplayCreateImage)/, null], ['interface', 'clavier et souris (observation globale)', /^(SetWindowsHookEx|GetAsyncKeyState|GetKeyState|RegisterRawInputDevices|CGEventTapCreate)/, null], ['interface', 'presse-papiers', /^(OpenClipboard|GetClipboardData|SetClipboardData)/, null], ['média', 'micro, caméra, son', /^(waveInOpen|capCreateCaptureWindow|MFCreateDeviceSource|AVAudio|snd_pcm_open|IMMDeviceEnumerator)/, null],
  ['anti-analyse', 'détection de débogueur', /^(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString|DebugActiveProcess)/, null], ['anti-analyse', 'détection de machine virtuelle (textes)', null, /VBoxGuest|VMware Tools|vmtoolsd|QEMU HARDDISK|Xen HVM|SbieDll/i], ['système', 'informations machine', /^(GetSystemInfo|GetComputerName|GetUserName|GetVersionEx|GetVolumeInformation|GetAdaptersInfo|uname|sysinfo|sysctlbyname|gethostname)/, null], ['système', 'WMI / COM', /^(CoCreateInstance|CoInitialize)/, /ROOT\\\\?CIMV2|IWbemServices/i], ['système', 'redémarrage ou arrêt', /^(ExitWindowsEx|InitiateSystemShutdown|reboot)/, null], ['synchronisation', 'mutex nommé', /^(CreateMutex|OpenMutex)/, null], ['fils', 'fils d’exécution', /^(CreateThread|_beginthreadex|pthread_create|dispatch_async)/, null], ['données', 'SQLite', /^sqlite3_/, /SQLite format 3/], ['données', 'compression', /^(compress2?|uncompress|inflate|deflate|LZ4_|ZSTD_|RtlDecompressBuffer)/, null], ['pilote', 'pilote ou périphérique', /^(DeviceIoControl|IoCreateDevice|WdfDriverCreate|ioctl|KeStackAttachProcess)/, null], ['calcul', 'GPU (OpenCL, CUDA, Vulkan, Direct3D)', /^(clCreateContext|cuInit|vkCreateInstance|D3D1[12]CreateDevice|MTLCreateSystemDefaultDevice)/, null],
];
/** Techniques MITRE ATT&CK que trahit chaque capacité (indices statiques, pas des preuves d'usage malveillant).
 *  Seules les correspondances nettes sont retenues : fichiers, mémoire, fils, chiffrement ou compression n'en ont pas ;
 *  l'injection et l'anti-débogage exigent des API qui les signent (voir attackOf). */
const ATTACK: Record<string, string[]> = {
  'connexions réseau (sockets)': ['T1095 Non-Application Layer Protocol'],
  'HTTP (WinINet, WinHTTP, libcurl, NSURLSession)': ['T1071.001 Application Layer Protocol: Web Protocols'],
  TLS: ['T1573.002 Encrypted Channel: Asymmetric Cryptography'],
  DNS: ['T1071.004 Application Layer Protocol: DNS'],
  'parcours de dossiers': ['T1083 File and Directory Discovery'],
  'lecture du registre': ['T1012 Query Registry'],
  'écriture du registre': ['T1112 Modify Registry'],
  'clé de démarrage automatique citée': ['T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder'],
  'services Windows': ['T1543.003 Create or Modify System Process: Windows Service'],
  'création de processus': ['T1106 Native API'],
  'énumération de processus': ['T1057 Process Discovery'],
  'jetons et privilèges': ['T1134 Access Token Manipulation'],
  'résolution dynamique d’API': ['T1129 Shared Modules'],
  'magasin de secrets du système': ['T1555 Credentials from Password Stores'],
  'capture d’écran': ['T1113 Screen Capture'],
  'clavier et souris (observation globale)': ['T1056.001 Input Capture: Keylogging'],
  'presse-papiers': ['T1115 Clipboard Data'],
  'micro, caméra, son': ['T1123 Audio Capture', 'T1125 Video Capture'],
  'détection de machine virtuelle (textes)': ['T1497.001 Virtualization/Sandbox Evasion: System Checks'],
  'informations machine': ['T1082 System Information Discovery'],
  'redémarrage ou arrêt': ['T1529 System Shutdown/Reboot'],
};
/** Techniques d'une capacité, affinées par les indices quand une même capacité couvre plusieurs mécanismes. */
export function attackOf(desc: string, apis: string[], texts: string[], all: Set<string>): string[] {
  const any = (re: RegExp) => apis.some((n) => re.test(n.replace(/^_+/, '')));
  const only = (re: RegExp, l: string[]) => (any(re) ? l : []);
  switch (desc) {
    // Lire la mémoire d'un autre processus n'est pas l'injecter : il faut y écrire ou y faire exécuter du code
    case 'mémoire d’un autre processus': return [...only(/^(WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|QueueUserAPC|SetThreadContext|NtMapViewOfSection|process_vm_writev|task_for_pid)/, ['T1055 Process Injection']), ...only(/^ptrace$/, ['T1055.008 Process Injection: Ptrace System Calls'])];
    // IsDebuggerPresent et OutputDebugString viennent de la bibliothèque d'exécution de presque tout programme MSVC
    case 'détection de débogueur': return only(/^(CheckRemoteDebuggerPresent|DebugActiveProcess)/, ['T1622 Debugger Evasion']);
    // GetKeyState sert à toute interface (touches de modification) ; l'observation globale passe par un crochet ou une scrutation
    case 'clavier et souris (observation globale)': return only(/^(SetWindowsHookEx|GetAsyncKeyState|CGEventTapCreate)/, ['T1056.001 Input Capture: Keylogging']);
    // BitBlt dessine dans toute fenêtre ; la capture se voit à PrintWindow, aux API dédiées, ou à BitBlt depuis le bureau
    case 'capture d’écran': return any(/^(PrintWindow|XGetImage|CGWindowListCreateImage|CGDisplayCreateImage)/) || (any(/^BitBlt$/) && all.has('GetDesktopWindow')) ? ['T1113 Screen Capture'] : [];
    // Écrire dans le presse-papiers n'est pas le collecter
    case 'presse-papiers': return only(/^GetClipboardData$/, ['T1115 Clipboard Data']);
    // Ouvrir le gestionnaire de services ou démarrer un service existant ne crée ni ne modifie de service
    case 'services Windows': return only(/^(CreateService|ChangeServiceConfig)/, ['T1543.003 Create or Modify System Process: Windows Service']);
    // Lire son jeton n'est pas le manipuler
    case 'jetons et privilèges': return only(/^(AdjustTokenPrivileges|setuid|setresuid|cap_set_proc)$/, ['T1134 Access Token Manipulation']);
  }
  if (desc === 'tâches planifiées') {
    const t = texts.join('\n'), l: string[] = [];
    if (/schtasks|ITaskService/i.test(t)) l.push('T1053.005 Scheduled Task/Job: Scheduled Task');
    if (/\/etc\/cron/i.test(t)) l.push('T1053.003 Scheduled Task/Job: Cron');
    if (/systemd\/system/i.test(t)) l.push('T1543.002 Create or Modify System Process: Systemd Service');
    if (/LaunchAgents/i.test(t)) l.push('T1543.001 Create or Modify System Process: Launch Agent');
    return l;
  }
  // COM seul est banal ; WMI se reconnaît à ses espaces de noms (ROOT\CIMV2, IWbemServices)
  if (desc === 'WMI / COM') return texts.some((s) => /CIMV2|IWbem/i.test(s)) ? ['T1047 Windows Management Instrumentation'] : [];
  return ATTACK[desc] ?? [];
}
const capped = (l: string[], n: number) => (l.length > n ? [...l.slice(0, n), `… ${l.length} en tout`] : l);
export function capabilities(x: Target): { famille: string; capacite: string; attack: string[]; indices: string[]; fonctions: string[] }[] {
  if (!x.isNative) return [];
  const p = x.program, an = x.analysis, out: any[] = [], strs = x.strings.list, all = new Set(p.imports.map((i) => i.name.replace(/^_+/, '')));
  for (const [fam, desc, api, str] of CAP) {
    const hits = api ? p.imports.filter((i) => api.test(i.name.replace(/^_+/, ''))) : [], fs = new Set<string>();
    for (const h of hits) { const tg = [h.addr, ...an.list.filter((f) => f.isImport && f.name === h.name).map((f) => f.addr)].filter(Boolean); for (const t of tg) for (const r of an.xrefs.toRange(t)) { const f = an.containing(r.from); if (f && !f.isImport) fs.add(an.display(f)); } }
    const st = str ? strs.filter((s) => str.test(s.text)) : [];
    if (hits.length || st.length) {
      const names = [...new Set(hits.map((h) => h.name))];
      out.push({ famille: fam, capacite: desc, attack: attackOf(desc, names, st.map((s) => s.text), all), indices: [...capped(names, 8), ...capped(st.map((s) => JSON.stringify(s.text.slice(0, 60))), 4)], fonctions: capped([...fs], 8) });
    }
  }
  return out;
}
/** Techniques ATT&CK distinctes, triées par identifiant. */
export const attackSummary = (caps: { attack: string[] }[]) => [...new Set(caps.flatMap((k) => k.attack))].sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));

const SECRETS: [string, RegExp][] = [
  ['clé privée PEM', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/], ['clé d’accès AWS', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/], ['clé d’API Google', /\bAIza[0-9A-Za-z_-]{35}\b/], ['jeton GitHub', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/], ['jeton GitLab', /\bglpat-[A-Za-z0-9_-]{20,}\b/], ['jeton Slack', /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/], ['crochet Slack', /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/], ['clé Stripe', /\b[sr]k_live_[A-Za-z0-9]{20,}\b/], ['clé Twilio', /\bSK[0-9a-f]{32}\b/], ['clé SendGrid', /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/], ['jeton JWT', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/], ['jeton Discord', /\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27,}\b/], ['jeton Telegram', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/], ['jeton npm', /\bnpm_[A-Za-z0-9]{36}\b/], ['jeton PyPI', /\bpypi-[A-Za-z0-9_-]{50,}\b/], ['clé OpenAI / Anthropic', /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b/], ['clé Azure Storage', /AccountKey=[A-Za-z0-9+/=]{60,}/], ['adresse avec mot de passe', /\b[a-z][a-z0-9+.-]{2,}:\/\/[^\s:@/]{1,60}:[^\s:@/]{3,80}@[\w.-]+/i], ['mot de passe en clair', /\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*["']?[^\s"'&;<>{}$%]{8,80}/i], ['URL Firebase', /[\w-]+\.firebaseio\.com/],
];
export function findSecrets(list: { text: string; where: string }[]): { genre: string; valeur: string; position: string }[] {
  const out: { genre: string; valeur: string; position: string }[] = [], seen = new Set<string>();
  for (const s of list) for (const [g, re] of SECRETS) { const m = s.text.match(re); if (!m || seen.has(g + m[0])) continue; if (g === 'mot de passe en clair' && /(%s|\{\}|null|undefined|true|false|required|invalid|example|placeholder)/i.test(m[0])) continue; seen.add(g + m[0]); const v = m[0]; out.push({ genre: g, valeur: v.length > 14 && !/BEGIN|firebase/.test(v) ? `${v.slice(0, 8)}…${v.slice(-3)} (${v.length} car.)` : v, position: s.where }); if (out.length > 500) return out; }
  return out;
}
export const sectionEntropy = (b: Uint8Array) => entropy(b);
