// Catalogue des logiciels de rétro-ingénierie : détection, installation, usage sans interface.
import { existsSync, readdirSync, statSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { homedir } from 'node:os';

export interface Ext {
  id: string; name: string; cat: string; what: string; url: string; free: boolean;
  /** Exécutables à chercher dans le PATH et dossiers habituels. */ bin: string[]; dirs?: string[]; env?: string;
  win?: string[]; pip?: string; npm?: string; brew?: string; apt?: string;
  /** Équivalent déjà intégré à Revelix. */ builtin?: string;
  /** Modèles d'arguments : {in} fichier, {out} sortie. */ run?: Record<string, string[]>;
  /** Session interactive. */ repl?: string[];
}
const W = (id: string): string[] => ['winget', 'install', '--id', id, '-e', '--accept-package-agreements', '--accept-source-agreements'];
const PF = process.env.ProgramFiles ?? 'C:\\Program Files', PF86 = process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)', LA = process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local');
export const CATALOG: Ext[] = [
  // Désassembleurs et décompilateurs natifs
  { id: 'ghidra', name: 'Ghidra', cat: 'natif', what: 'Suite complète de la NSA ; projets, débogueur, scripts', url: 'https://ghidra-sre.org', free: true, bin: ['analyzeHeadless', 'analyzeHeadless.bat', 'support/analyzeHeadless.bat', 'support/analyzeHeadless'], env: 'GHIDRA_INSTALL_DIR', dirs: [join(PF, 'ghidra*'), join(homedir(), 'ghidra*'), 'C:\\ghidra*', '/opt/ghidra*', '/usr/share/ghidra'], brew: 'ghidra', apt: 'ghidra', builtin: 'décompilateur Ghidra embarqué (180 processeurs)', run: { analyse: ['{out}', 'revelix', '-import', '{in}', '-deleteProject'] } },
  { id: 'ida', name: 'IDA Pro / IDA Free', cat: 'natif', what: 'Désassembleur et décompilateur Hex-Rays', url: 'https://hex-rays.com', free: false, bin: ['idat64', 'idat', 'ida64', 'ida'], dirs: [join(PF, 'IDA*')], run: { analyse: ['-A', '-B', '{in}'] } },
  { id: 'binja', name: 'Binary Ninja', cat: 'natif', what: 'Désassembleur à représentation intermédiaire', url: 'https://binary.ninja', free: false, bin: ['binaryninja'], dirs: [join(PF, 'Vector35', 'BinaryNinja'), join(LA, 'Programs', 'Vector35', 'BinaryNinja')] },
  { id: 'hopper', name: 'Hopper', cat: 'natif', what: 'Désassembleur macOS / Linux', url: 'https://www.hopperapp.com', free: false, bin: ['hopper'] },
  { id: 'rizin', name: 'Rizin', cat: 'natif', what: 'Analyse en ligne de commande, débogueur', url: 'https://rizin.re', free: true, bin: ['rizin'], win: W('Rizin.Rizin'), brew: 'rizin', repl: ['-q0', '{in}'], run: { info: ['-q', '-c', 'iI;iS;ii', '{in}'], analyse: ['-q', '-c', 'aaa;afl', '{in}'] } },
  { id: 'radare2', name: 'radare2', cat: 'natif', what: 'Analyse en ligne de commande, débogueur', url: 'https://radare.org', free: true, bin: ['r2', 'radare2'], win: W('radareorg.radare2'), brew: 'radare2', apt: 'radare2', repl: ['-q0', '{in}'], run: { info: ['-q', '-c', 'iI;iS;ii', '{in}'] } },
  { id: 'cutter', name: 'Cutter', cat: 'natif', what: 'Interface graphique de Rizin', url: 'https://cutter.re', free: true, bin: ['cutter'], win: W('Rizin.Cutter'), brew: 'cutter' },
  { id: 'retdec', name: 'RetDec', cat: 'natif', what: 'Décompilateur vers C', url: 'https://github.com/avast/retdec', free: true, bin: ['retdec-decompiler'], run: { decompile: ['{in}', '-o', '{out}'] } },
  { id: 'angr', name: 'angr', cat: 'natif', what: 'Analyse de programmes en Python', url: 'https://angr.io', free: true, bin: [], pip: 'angr' },
  { id: 'capstone', name: 'Capstone', cat: 'natif', what: 'Désassembleur (bibliothèque)', url: 'https://www.capstone-engine.org', free: true, bin: ['cstool'], pip: 'capstone', builtin: 'SLEIGH et iced-x86 embarqués' },
  { id: 'binutils', name: 'GNU binutils', cat: 'natif', what: 'objdump, readelf, nm, strings', url: 'https://www.gnu.org/software/binutils/', free: true, bin: ['objdump', 'readelf', 'nm'], apt: 'binutils', brew: 'binutils', builtin: 'inspect, disassemble, strings', run: { entetes: ['-x', '{in}'], code: ['-d', '{in}'] } },
  { id: 'llvm', name: 'LLVM tools', cat: 'natif', what: 'llvm-objdump, llvm-readobj, llvm-pdbutil, lldb', url: 'https://llvm.org', free: true, bin: ['llvm-objdump', 'llvm-readobj'], dirs: [join(PF, 'LLVM', 'bin')], win: W('LLVM.LLVM'), brew: 'llvm', apt: 'llvm', run: { entetes: ['--all-headers', '{in}'] } },
  { id: 'dumpbin', name: 'dumpbin (MSVC)', cat: 'natif', what: 'Inspection PE', url: 'https://visualstudio.microsoft.com', free: true, bin: ['dumpbin'], builtin: 'inspect' },
  { id: 'die', name: 'Detect It Easy', cat: 'triage', what: 'Identification de compilateurs et d’empaqueteurs', url: 'https://github.com/horsicq/Detect-It-Easy', free: true, bin: ['diec', 'die'], win: W('horsicq.DIE-engine'), builtin: 'identify', run: { scan: ['-j', '{in}'] } },
  { id: 'capa', name: 'capa', cat: 'triage', what: 'Capacités d’un exécutable (règles Mandiant)', url: 'https://github.com/mandiant/capa', free: true, bin: ['capa'], pip: 'flare-capa', run: { scan: ['-j', '{in}'] } },
  { id: 'floss', name: 'FLOSS', cat: 'triage', what: 'Chaînes dissimulées', url: 'https://github.com/mandiant/flare-floss', free: true, bin: ['floss'], pip: 'flare-floss', run: { chaines: ['-j', '{in}'] } },
  { id: 'yara', name: 'YARA', cat: 'triage', what: 'Règles de reconnaissance', url: 'https://virustotal.github.io/yara/', free: true, bin: ['yara64', 'yara'], win: W('VirusTotal.YARA'), builtin: 'yara (YARA-X embarqué)' },
  { id: 'pestudio', name: 'PEStudio', cat: 'triage', what: 'Examen de PE', url: 'https://www.winitor.com', free: true, bin: ['pestudio'], builtin: 'inspect, hardening' },
  { id: 'pebear', name: 'PE-bear', cat: 'triage', what: 'Éditeur PE', url: 'https://github.com/hasherezade/pe-bear', free: true, bin: ['PE-bear'], win: W('hasherezade.PE-bear') },
  { id: 'upx', name: 'UPX', cat: 'triage', what: 'Compression et décompression d’exécutables', url: 'https://upx.github.io', free: true, bin: ['upx'], win: W('UPX.UPX'), brew: 'upx', apt: 'upx-ucl', run: { decompresser: ['-d', '-o', '{out}', '{in}'], test: ['-t', '{in}'] } },
  // Débogueurs et instrumentation
  { id: 'gdb', name: 'GDB', cat: 'débogage', what: 'Débogueur GNU', url: 'https://sourceware.org/gdb/', free: true, bin: ['gdb', 'gdb-multiarch'], apt: 'gdb', brew: 'gdb', repl: ['-q', '-nx', '{in}'] },
  { id: 'lldb', name: 'LLDB', cat: 'débogage', what: 'Débogueur LLVM', url: 'https://lldb.llvm.org', free: true, bin: ['lldb'], dirs: [join(PF, 'LLVM', 'bin')], win: W('LLVM.LLVM'), repl: ['{in}'] },
  { id: 'cdb', name: 'CDB / WinDbg', cat: 'débogage', what: 'Débogueurs Microsoft', url: 'https://learn.microsoft.com/windows-hardware/drivers/debugger/', free: true, bin: ['cdb', 'windbgx', 'kd'], dirs: [join(PF86, 'Windows Kits', '10', 'Debuggers', 'x64')], win: W('Microsoft.WinDbg'), repl: ['-z', '{in}'], run: { analyse_dump: ['-z', '{in}', '-c', '!analyze -v; q'] } },
  { id: 'x64dbg', name: 'x64dbg', cat: 'débogage', what: 'Débogueur Windows', url: 'https://x64dbg.com', free: true, bin: ['x64dbg', 'x96dbg'], win: W('x64dbg.x64dbg') },
  { id: 'frida', name: 'Frida', cat: 'instrumentation', what: 'Instrumentation dynamique', url: 'https://frida.re', free: true, bin: ['frida', 'frida-ps', 'frida-trace'], pip: 'frida-tools' },
  { id: 'objection', name: 'objection', cat: 'instrumentation', what: 'Exploration mobile fondée sur Frida', url: 'https://github.com/sensepost/objection', free: true, bin: ['objection'], pip: 'objection' },
  { id: 'dynamorio', name: 'DynamoRIO', cat: 'instrumentation', what: 'Instrumentation binaire', url: 'https://dynamorio.org', free: true, bin: ['drrun'] },
  { id: 'pin', name: 'Intel Pin', cat: 'instrumentation', what: 'Instrumentation binaire', url: 'https://www.intel.com/content/www/us/en/developer/articles/tool/pin-a-dynamic-binary-instrumentation-tool.html', free: true, bin: ['pin'] },
  { id: 'qemu', name: 'QEMU', cat: 'instrumentation', what: 'Émulation de systèmes et de processeurs', url: 'https://www.qemu.org', free: true, bin: ['qemu-system-x86_64', 'qemu-arm'], dirs: [join(PF, 'qemu')], win: W('SoftwareFreedomConservancy.QEMU'), brew: 'qemu', apt: 'qemu-system' },
  { id: 'unicorn', name: 'Unicorn', cat: 'instrumentation', what: 'Émulateur de processeurs (bibliothèque)', url: 'https://www.unicorn-engine.org', free: true, bin: [], pip: 'unicorn', builtin: 'emulate (p-code, 180 processeurs)' },
  { id: 'procmon', name: 'Process Monitor', cat: 'observation', what: 'Fichiers, registre, processus', url: 'https://learn.microsoft.com/sysinternals/downloads/procmon', free: true, bin: ['Procmon64', 'Procmon'], win: W('Microsoft.Sysinternals.ProcessMonitor') },
  { id: 'strace', name: 'strace / ltrace', cat: 'observation', what: 'Appels système Linux', url: 'https://strace.io', free: true, bin: ['strace', 'ltrace'], apt: 'strace' },
  { id: 'apimonitor', name: 'API Monitor', cat: 'observation', what: 'Appels d’API Windows', url: 'http://www.rohitab.com/apimonitor', free: true, bin: ['apimonitor-x64'] },
  // .NET
  { id: 'ilspy', name: 'ILSpy', cat: '.NET', what: 'Décompilateur C#', url: 'https://github.com/icsharpcode/ILSpy', free: true, bin: ['ilspycmd'], win: W('icsharpcode.ILSpy'), builtin: 'dotnet', run: { decompile: ['-p', '-o', '{out}', '{in}'] } },
  { id: 'dnspy', name: 'dnSpyEx', cat: '.NET', what: 'Débogueur et éditeur .NET', url: 'https://github.com/dnSpyEx/dnSpy', free: true, bin: ['dnSpy', 'dnSpy.Console'], win: W('dnSpyEx.dnSpy'), builtin: 'dotnet', run: { decompile: ['-o', '{out}', '{in}'] } },
  { id: 'de4dot', name: 'de4dot', cat: '.NET', what: 'Retrait d’obfuscation .NET', url: 'https://github.com/de4dot/de4dot', free: true, bin: ['de4dot'], run: { nettoyer: ['{in}', '-o', '{out}'] } },
  // Java, Android
  { id: 'jadx', name: 'jadx', cat: 'Android', what: 'Décompilateur DEX', url: 'https://github.com/skylot/jadx', free: true, bin: ['jadx'], brew: 'jadx', win: W('skylot.jadx'), builtin: 'android, java', run: { decompile: ['-d', '{out}', '{in}'] } },
  { id: 'apktool', name: 'apktool', cat: 'Android', what: 'Décodage et reconstruction d’APK', url: 'https://apktool.org', free: true, bin: ['apktool', 'apktool.bat'], brew: 'apktool', apt: 'apktool', builtin: 'android', run: { decoder: ['d', '-o', '{out}', '{in}'] } },
  { id: 'jeb', name: 'JEB', cat: 'Android', what: 'Décompilateur commercial', url: 'https://www.pnfsoftware.com', free: false, bin: ['jeb_wincon.bat', 'jeb_linux.sh'] },
  { id: 'cfr', name: 'CFR', cat: 'Java', what: 'Décompilateur Java', url: 'https://www.benf.org/other/cfr/', free: true, bin: ['cfr'], builtin: 'java (Vineflower embarqué)', run: { decompile: ['{in}', '--outputdir', '{out}'] } },
  { id: 'procyon', name: 'Procyon', cat: 'Java', what: 'Décompilateur Java', url: 'https://github.com/mstrobel/procyon', free: true, bin: ['procyon'], builtin: 'java' },
  { id: 'bytecodeviewer', name: 'Bytecode Viewer', cat: 'Java', what: 'Atelier Java / Android', url: 'https://github.com/Konloch/bytecode-viewer', free: true, bin: ['bytecode-viewer'] },
  { id: 'adb', name: 'Android Debug Bridge', cat: 'Android', what: 'Appareils Android', url: 'https://developer.android.com/tools/adb', free: true, bin: ['adb'], dirs: [join(LA, 'Android', 'Sdk', 'platform-tools')], win: W('Google.PlatformTools'), brew: 'android-platform-tools', apt: 'adb' },
  { id: 'scrcpy', name: 'scrcpy', cat: 'Android', what: 'Affichage d’un appareil', url: 'https://github.com/Genymobile/scrcpy', free: true, bin: ['scrcpy'], win: W('Genymobile.scrcpy'), brew: 'scrcpy' },
  { id: 'apksigner', name: 'apksigner / aapt2', cat: 'Android', what: 'Outils de construction Android', url: 'https://developer.android.com/tools', free: true, bin: ['apksigner', 'aapt2'], builtin: 'android view=signature' },
  { id: 'blutter', name: 'blutter', cat: 'Android', what: 'Applications Flutter', url: 'https://github.com/worawit/blutter', free: true, bin: ['blutter'] },
  { id: 'hbctool', name: 'hermes-dec', cat: 'Android', what: 'Bytecode Hermes', url: 'https://github.com/P1sec/hermes-dec', free: true, bin: ['hbc-decompiler'], pip: 'hermes-dec', builtin: 'hermes' },
  { id: 'il2cppdumper', name: 'Il2CppDumper', cat: 'jeux', what: 'Unity IL2CPP', url: 'https://github.com/Perfare/Il2CppDumper', free: true, bin: ['Il2CppDumper'], builtin: 'il2cpp' },
  { id: 'assetripper', name: 'AssetRipper', cat: 'jeux', what: 'Ressources Unity', url: 'https://github.com/AssetRipper/AssetRipper', free: true, bin: ['AssetRipper'] },
  // Python, Lua, divers
  { id: 'pycdc', name: 'pycdc', cat: 'Python', what: 'Décompilateur .pyc', url: 'https://github.com/zrax/pycdc', free: true, bin: ['pycdc'], builtin: 'python (2.7 à 3.14)', run: { decompile: ['{in}'] } },
  { id: 'uncompyle6', name: 'uncompyle6', cat: 'Python', what: 'Décompilateur .pyc (≤ 3.8)', url: 'https://github.com/rocky/python-uncompyle6', free: true, bin: ['uncompyle6'], pip: 'uncompyle6', builtin: 'python' },
  { id: 'pyinstxtractor', name: 'pyinstxtractor', cat: 'Python', what: 'Archives PyInstaller', url: 'https://github.com/extremecoders-re/pyinstxtractor', free: true, bin: ['pyinstxtractor'], builtin: 'python view=pyinstaller' },
  { id: 'unluac', name: 'unluac', cat: 'Lua', what: 'Décompilateur Lua', url: 'https://sourceforge.net/projects/unluac/', free: true, bin: ['unluac'], builtin: 'lua' },
  { id: 'wabt', name: 'WABT', cat: 'WebAssembly', what: 'wasm2wat, wasm-decompile', url: 'https://github.com/WebAssembly/wabt', free: true, bin: ['wasm2wat', 'wasm-decompile'], brew: 'wabt', apt: 'wabt', builtin: 'wasm', run: { wat: ['{in}', '-o', '{out}'] } },
  { id: 'binaryen', name: 'Binaryen', cat: 'WebAssembly', what: 'wasm-opt, wasm-dis', url: 'https://github.com/WebAssembly/binaryen', free: true, bin: ['wasm-dis', 'wasm-opt'], brew: 'binaryen', apt: 'binaryen' },
  // Micrologiciels
  { id: 'binwalk', name: 'binwalk', cat: 'micrologiciels', what: 'Recherche et extraction', url: 'https://github.com/ReFirmLabs/binwalk', free: true, bin: ['binwalk'], apt: 'binwalk', brew: 'binwalk', builtin: 'scan_embedded, extract_firmware', run: { scan: ['{in}'] } },
  { id: 'unblob', name: 'unblob', cat: 'micrologiciels', what: 'Extraction récursive', url: 'https://unblob.org', free: true, bin: ['unblob'], pip: 'unblob', builtin: 'extract_firmware', run: { extraire: ['-e', '{out}', '{in}'] } },
  { id: 'uefitool', name: 'UEFITool', cat: 'micrologiciels', what: 'Images UEFI', url: 'https://github.com/LongSoft/UEFITool', free: true, bin: ['UEFIExtract', 'UEFITool', 'UEFIFind'], builtin: 'uefi', run: { extraire: ['{in}', 'all'] } },
  { id: '7zip', name: '7-Zip', cat: 'archives', what: 'Archives (dont RAR, LZX)', url: 'https://www.7-zip.org', free: true, bin: ['7z', '7zz'], dirs: [join(PF, '7-Zip')], win: W('7zip.7zip'), brew: 'sevenzip', apt: '7zip', builtin: 'unpack (sauf RAR)', run: { lister: ['l', '{in}'], extraire: ['x', '{in}', '-o{out}', '-y'] } },
  { id: 'innoextract', name: 'innoextract', cat: 'archives', what: 'Installateurs Inno Setup', url: 'https://constexpr.org/innoextract/', free: true, bin: ['innoextract'], brew: 'innoextract', apt: 'innoextract', run: { extraire: ['-d', '{out}', '{in}'], lister: ['-l', '{in}'] } },
  { id: 'flashrom', name: 'flashrom', cat: 'micrologiciels', what: 'Lecture de puces flash', url: 'https://www.flashrom.org', free: true, bin: ['flashrom'], apt: 'flashrom', brew: 'flashrom' },
  { id: 'openocd', name: 'OpenOCD', cat: 'micrologiciels', what: 'JTAG / SWD', url: 'https://openocd.org', free: true, bin: ['openocd'], apt: 'openocd', brew: 'openocd' },
  { id: 'sigrok', name: 'sigrok-cli', cat: 'signaux', what: 'Décodage de signaux (SPI, I²C, UART…)', url: 'https://sigrok.org', free: true, bin: ['sigrok-cli'], apt: 'sigrok-cli', run: { info: ['-i', '{in}', '--show'] } },
  // Réseau, Web
  { id: 'wireshark', name: 'Wireshark / tshark', cat: 'réseau', what: 'Analyse réseau', url: 'https://www.wireshark.org', free: true, bin: ['tshark', 'wireshark'], dirs: [join(PF, 'Wireshark')], win: W('WiresharkFoundation.Wireshark'), brew: 'wireshark', apt: 'tshark', builtin: 'pcap', run: { resume: ['-r', '{in}', '-q', '-z', 'conv,tcp'], champs: ['-r', '{in}', '-T', 'json'] } },
  { id: 'mitmproxy', name: 'mitmproxy', cat: 'réseau', what: 'Proxy d’observation HTTP(S)', url: 'https://mitmproxy.org', free: true, bin: ['mitmdump', 'mitmproxy'], win: W('mitmproxy.mitmproxy'), brew: 'mitmproxy', pip: 'mitmproxy', run: { lire: ['-nr', '{in}'] } },
  { id: 'zeek', name: 'Zeek', cat: 'réseau', what: 'Journaux réseau', url: 'https://zeek.org', free: true, bin: ['zeek'] },
  { id: 'webcrack', name: 'webcrack', cat: 'web', what: 'Débundlage et désobfuscation', url: 'https://github.com/j4k0xb/webcrack', free: true, bin: ['webcrack'], npm: 'webcrack', builtin: 'js' },
  { id: 'chrome', name: 'Chrome / Edge (CDP)', cat: 'web', what: 'Navigateur observable', url: 'https://www.google.com/chrome/', free: true, bin: ['chrome', 'msedge', 'google-chrome', 'chromium'], dirs: [join(PF, 'Google', 'Chrome', 'Application'), join(PF86, 'Microsoft', 'Edge', 'Application')], builtin: 'browser' },
  // Différences, crypto, contraintes
  { id: 'bindiff', name: 'BinDiff', cat: 'comparaison', what: 'Comparaison de binaires', url: 'https://www.zynamics.com/bindiff.html', free: true, bin: ['bindiff'], builtin: 'diff' },
  { id: 'diaphora', name: 'Diaphora', cat: 'comparaison', what: 'Comparaison (IDA)', url: 'https://github.com/joxeankoret/diaphora', free: true, bin: [], builtin: 'diff' },
  { id: 'ghidriff', name: 'ghidriff', cat: 'comparaison', what: 'Comparaison (Ghidra)', url: 'https://github.com/clearbluejar/ghidriff', free: true, bin: ['ghidriff'], pip: 'ghidriff', builtin: 'diff' },
  { id: 'z3', name: 'Z3', cat: 'contraintes', what: 'Solveur SMT', url: 'https://github.com/Z3Prover/z3', free: true, bin: ['z3'], pip: 'z3-solver', builtin: 'solve (z3 embarqué)' },
  { id: 'miasm', name: 'Miasm', cat: 'contraintes', what: 'Cadre de rétro-ingénierie en Python', url: 'https://miasm.re', free: true, bin: [], pip: 'miasm' },
  { id: 'triton', name: 'Triton', cat: 'contraintes', what: 'Exécution concolique', url: 'https://triton-library.github.io', free: true, bin: [], pip: 'triton-library' },
  { id: 'detect-secrets', name: 'Detect-Secrets', cat: 'triage', what: 'Recherche de secrets dans du code', url: 'https://github.com/Yelp/detect-secrets', free: true, bin: ['detect-secrets'], pip: 'detect-secrets' },
  { id: 'exiftool', name: 'ExifTool', cat: 'triage', what: 'Métadonnées de fichiers', url: 'https://exiftool.org', free: true, bin: ['exiftool'], win: W('OliverBetz.ExifTool'), brew: 'exiftool', apt: 'libimage-exiftool-perl', run: { metadonnees: ['-j', '{in}'] } },
  { id: 'imhex', name: 'ImHex', cat: 'hexadécimal', what: 'Éditeur hexadécimal à motifs', url: 'https://imhex.werwolv.net', free: true, bin: ['imhex'], win: W('WerWolv.ImHex'), brew: 'imhex' },
  { id: 'kaitai', name: 'Kaitai Struct', cat: 'hexadécimal', what: 'Description de formats', url: 'https://kaitai.io', free: true, bin: ['ksdump', 'kaitai-struct-compiler'], brew: 'kaitai-struct-compiler' },
  { id: 'hiew', name: 'Hiew', cat: 'hexadécimal', what: 'Éditeur hexadécimal', url: 'http://www.hiew.ru', free: false, bin: ['hiew32'] },
  { id: 'volatility', name: 'Volatility 3', cat: 'mémoire', what: 'Analyse de captures mémoire', url: 'https://volatilityfoundation.org', free: true, bin: ['vol', 'vol3'], pip: 'volatility3', run: { info: ['-f', '{in}', 'windows.info'], processus: ['-f', '{in}', 'windows.pslist'] } },
  { id: 'class-dump', name: 'class-dump / ipsw', cat: 'Apple', what: 'En-têtes Objective-C, images iOS', url: 'https://github.com/blacktop/ipsw', free: true, bin: ['ipsw', 'class-dump'], brew: 'blacktop/tap/ipsw', builtin: 'inspect view=objc', run: { classes: ['class-dump', '{in}'] } },
  { id: 'otool', name: 'otool / codesign', cat: 'Apple', what: 'Outils Xcode', url: 'https://developer.apple.com/xcode/', free: true, bin: ['otool', 'codesign', 'swift-demangle'], builtin: 'inspect, demangle' },
  { id: 'sysinternals', name: 'Sysinternals sigcheck', cat: 'triage', what: 'Signatures Windows', url: 'https://learn.microsoft.com/sysinternals/', free: true, bin: ['sigcheck64', 'sigcheck'], builtin: 'inspect view=certificates', run: { signature: ['-accepteula', '-nobanner', '-a', '{in}'] } },
  { id: 'ffmpeg', name: 'FFmpeg', cat: 'médias', what: 'Conteneurs audio et vidéo', url: 'https://ffmpeg.org', free: true, bin: ['ffprobe', 'ffmpeg'], win: W('Gyan.FFmpeg'), brew: 'ffmpeg', apt: 'ffmpeg', run: { info: ['-hide_banner', '-show_format', '-show_streams', '-of', 'json', '{in}'] } },
];
const EXTS = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
const isFile = (p: string) => { try { return statSync(p).isFile(); } catch { return false; } };
function expand(d: string): string[] { if (!d.includes('*')) return existsSync(d) ? [d] : []; const parts = d.split(/[\\/]/), k = parts.findIndex((x) => x.includes('*')), base = parts.slice(0, k).join(process.platform === 'win32' ? '\\' : '/') || '/'; const re = new RegExp('^' + parts[k].replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i'); try { return readdirSync(base).filter((x) => re.test(x)).map((x) => join(base, x, ...parts.slice(k + 1))).filter((x) => existsSync(x)); } catch { return []; } }
const memo = new Map<string, string | null>();
/** Chemin du premier exécutable trouvé. */
export function locate(e: Ext, name?: string): string | null {
  const key = e.id + (name ?? '');
  if (memo.has(key)) return memo.get(key)!;
  const dirs = [...(e.env && process.env[e.env] ? [process.env[e.env]!] : []), ...(process.env.PATH ?? '').split(delimiter), ...(e.dirs ?? []).flatMap(expand)];
  for (const b of name ? [name] : e.bin) for (const d of dirs) { if (!d) continue; for (const x of EXTS) { const p = join(d.replace(/^"|"$/g, ''), b + (b.toLowerCase().endsWith(x) ? '' : x)); if (isFile(p)) { memo.set(key, p); return p; } } }
  memo.set(key, null);
  return null;
}
export const clearLocate = () => memo.clear();
/** Commande d'installation pour ce système. */
export function installCommand(e: Ext): string[] | null { if (process.platform === 'win32' && e.win) return e.win; if (process.platform === 'darwin' && e.brew) return ['brew', 'install', e.brew]; if (process.platform === 'linux' && e.apt) return ['sudo', 'apt-get', 'install', '-y', e.apt]; if (e.pip) return [process.platform === 'win32' ? 'py' : 'python3', '-m', 'pip', 'install', '--user', e.pip]; if (e.npm) return ['npm', 'install', '-g', e.npm]; return null; }
