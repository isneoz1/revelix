// Identification de formats : plus de 250 signatures, sans outil externe.
import { Bin } from '../util/bin.ts';
import { isPe } from './pe.ts';
import { cortexM, isDol } from '../native/loaders.ts';
import { isCoffObject, isBigObj, isObjectArchive, archiveObjects } from '../native/objects.ts';
import { isElf } from './elf.ts';
import { isSquash } from '../archive/squash.ts';
import { minixVersion, ufsAt, lvmAt, isYaffs } from '../archive/fwfs.ts';
import { vendorKind } from '../archive/vendor.ts';
import { isArc } from '../archive/more.ts';
import { isMacho, isFat } from './macho.ts';
import { isOcamlExe } from '../managed/ocaml.ts';
import { isNds, isSmd } from './roms.ts';
import { isBink, isVkCache } from './assets.ts';
import { isLabview, labviewDesc } from './labview.ts';
import { isOneNote } from './packed.ts';
import { isK8sAudit } from './auditlog.ts';

export type Category = 'native' | 'managed' | 'mobile' | 'archive' | 'firmware' | 'filesystem' | 'document' | 'image' | 'audio' | 'video' | 'font' | 'script' | 'web' | 'data' | 'network' | 'crypto' | 'model' | 'game' | 'debug' | 'text' | 'unknown';
export interface Ident { type: string; category: Category; desc: string; mime?: string }

type Sig = [number, string, string, Category, string, string?];
// [décalage, motif, type, catégorie, description, mime] — motif : texte, ou « hex:… » avec ?? pour un octet libre
const SIGS: Sig[] = [
  [0, 'hex:0061736d', 'wasm', 'managed', 'WebAssembly', 'application/wasm'], [0, 'dex\n', 'dex', 'mobile', 'Dalvik DEX (Android)'], [0, 'cdex', 'cdex', 'mobile', 'Compact DEX'], [0, 'vdex', 'vdex', 'mobile', 'VDEX Android'], [0, 'oat\n', 'oat', 'mobile', 'OAT Android'], [0, 'art\n', 'art', 'mobile', 'Image ART Android'],
  [0, 'hex:03000800', 'axml', 'mobile', 'XML binaire Android'], [0, 'hex:02000c00', 'arsc', 'mobile', 'Table de ressources Android (resources.arsc)'], [0, 'ANDROID!', 'bootimg', 'firmware', 'Image de démarrage Android'], [0, 'VNDRBOOT', 'vendorboot', 'firmware', 'Image vendor_boot Android'], [0, 'CrAU', 'ota', 'firmware', 'Charge OTA Android (payload.bin)'], [0, 'hex:3aff26ed', 'sparse', 'firmware', 'Image Android sparse'], [0, 'AVB0', 'vbmeta', 'firmware', 'vbmeta Android'], [0, 'hex:d7b7ab1e', 'dtbo', 'firmware', 'Table DTBO Android'], [0, 'hex:c61fbc03c103191f', 'hermes', 'mobile', 'Bytecode Hermes (React Native)'], [0, 'hex:f5f5dcdc', 'flutter', 'mobile', 'Instantané Dart'], [0, 'PANDA\0\0\0', 'abc', 'mobile', 'Bytecode Ark (HarmonyOS)'],
  [0, 'PK\x03\x04', 'zip', 'archive', 'Archive ZIP', 'application/zip'], [0, 'PK\x05\x06', 'zip', 'archive', 'Archive ZIP vide'], [0, 'PK\x07\x08', 'zip', 'archive', 'Archive ZIP fractionnée'], [0, 'hex:1f8b', 'gzip', 'archive', 'Flux gzip', 'application/gzip'], [0, 'BZh', 'bzip2', 'archive', 'Flux bzip2'], [0, 'hex:fd377a585a00', 'xz', 'archive', 'Flux XZ'], [0, 'hex:28b52ffd', 'zstd', 'archive', 'Flux Zstandard'], [0, 'hex:04224d18', 'lz4', 'archive', 'Trame LZ4'], [0, 'hex:02214c18', 'lz4legacy', 'archive', 'LZ4 (ancien format, noyau Linux)'], [0, 'hex:894c5a4f000d0a1a0a', 'lzop', 'archive', 'LZO (lzop)'], [0, 'hex:377abcaf271c', '7z', 'archive', 'Archive 7-Zip'], [0, 'Rar!\x1a\x07', 'rar', 'archive', 'Archive RAR'], [0, 'MSCF', 'cab', 'archive', 'Cabinet Microsoft'], [257, 'ustar', 'tar', 'archive', 'Archive TAR', 'application/x-tar'], [0, '!<arch>\n', 'ar', 'archive', 'Archive ar / bibliothèque statique'], [0, '!<thin>\n', 'ar', 'archive', 'Archive ar mince (GNU)'], [0, '!<thin>\n', 'ar', 'archive', 'Archive ar mince'], [0, '070701', 'cpio', 'archive', 'Archive cpio (newc)'], [0, '070702', 'cpio', 'archive', 'Archive cpio (crc)'], [0, '070707', 'cpio', 'archive', 'Archive cpio (odc)'], [0, 'hex:c771', 'cpio', 'archive', 'Archive cpio binaire'], [0, 'hex:edabeedb', 'rpm', 'archive', 'Paquet RPM'], [0, 'xar!', 'xar', 'archive', 'Archive XAR (.pkg macOS)'], [0, 'hex:60ea', 'arj', 'archive', 'Archive ARJ'], [2, '-lh', 'lha', 'archive', 'Archive LHA/LZH'], [0, 'ITSF', 'chm', 'document', 'Aide Windows compilée (CHM)'], [0, 'hex:5d00008000', 'lzma', 'archive', 'Flux LZMA'], [0, 'hex:5d00000004', 'lzma', 'archive', 'Flux LZMA'], [0, 'LZIP', 'lzip', 'archive', 'Flux lzip'], [0, 'hex:1f9d', 'compress', 'archive', 'Flux compress (.Z)'], [0, 'hex:785634121000', 'lzfse', 'archive', 'LZFSE'], [0, 'bvx2', 'lzfse', 'archive', 'LZFSE (Apple)'], [0, 'pbzx', 'pbzx', 'archive', 'pbzx (Apple)'], [0, 'AA01', 'aar', 'archive', 'Apple Archive'], [0, 'YAA1', 'aar', 'archive', 'Apple Archive'], [0, 'AEA1', 'aea', 'archive', 'Apple Encrypted Archive'], [0, 'SZDD\x88\xf0\x27\x33', 'szdd', 'archive', 'COMPRESS.EXE Microsoft'], [0, 'KWAJ', 'kwaj', 'archive', 'KWAJ Microsoft'], [0, 'StuffIt', 'sit', 'archive', 'StuffIt'], [0, 'hex:0e0000001a', 'ace', 'archive', 'Archive'], [7, '**ACE**', 'ace', 'archive', 'Archive ACE'], [20, 'hex:dca7c4fd', 'zoo', 'archive', 'Archive ZOO'],
  [0, 'hex:d0cf11e0a1b11ae1', 'ole', 'document', 'Document OLE2 (Office 97-2003, MSI, MSG)'], [0, '%PDF-', 'pdf', 'document', 'Document PDF', 'application/pdf'], [0, '{\\rtf', 'rtf', 'document', 'Document RTF'], [0, 'hex:4c00000001140200', 'lnk', 'data', 'Raccourci Windows (.lnk)'], [0, 'ITOLITLS', 'lit', 'document', 'Microsoft Reader'], [0, 'hex:e4525c7b8cd8a74d', 'one', 'document', 'OneNote'], [0, '%!PS', 'ps', 'document', 'PostScript'], [0, 'AT&TFORM', 'djvu', 'document', 'DjVu'], [0, 'hex:3f5f0300', 'hlp', 'document', 'Aide Windows (HLP)'], [60, 'BOOKMOBI', 'mobi', 'document', 'Livre Kindle (MOBI)'],
  [0, 'regf', 'regf', 'data', 'Ruche de registre Windows'], [0, 'ElfFile\0', 'evtx', 'data', 'Journal d’événements Windows (EVTX)'], [0, 'MAM\x04', 'prefetch', 'data', 'Prefetch Windows compressé'], [4, 'SCCA', 'prefetch', 'data', 'Prefetch Windows'], [0, 'MDMP', 'minidump', 'debug', 'Minidump Windows'], [0, 'PAGEDU64', 'dump64', 'debug', 'Vidage mémoire Windows 64 bits'], [0, 'PAGEDUMP', 'dump32', 'debug', 'Vidage mémoire Windows 32 bits'], [0, 'Microsoft C/C++ MSF 7.00', 'pdb', 'debug', 'Base de symboles PDB'], [0, 'Microsoft C/C++ program database 2.00', 'pdb2', 'debug', 'PDB 2.0'], [0, 'BSJB', 'ppdb', 'debug', 'PDB portable .NET / métadonnées'], [0, 'hex:7573660a', 'usf', 'data', 'USF'], [0, 'FILE0', 'mft', 'data', 'Entrée MFT NTFS'], [0, 'RSTR', 'logfile', 'data', '$LogFile NTFS'], [0, 'hex:efcdab89', 'esedb', 'data', 'Base ESE'], [4, 'hex:efcdab89', 'esedb', 'data', 'Base ESE (ntds.dit, WebCache)'],
  [0, 'SQLite format 3\0', 'sqlite', 'data', 'Base SQLite 3'], [0, 'hex:377f0682', 'sqlitewal', 'data', 'Journal WAL SQLite'], [0, 'hex:377f0683', 'sqlitewal', 'data', 'Journal WAL SQLite'], [0, 'bplist00', 'bplist', 'data', 'Plist binaire Apple'], [0, 'NIBArchive', 'nib', 'data', 'NIB Apple compilé'], [0, 'BOMStore', 'bom', 'data', 'BOM / catalogue Assets.car Apple'], [0, 'hex:0000000d0000000100', 'dsstore', 'data', '.DS_Store'], [4, 'Bud1', 'dsstore', 'data', '.DS_Store macOS'], [0, 'kych', 'keychain', 'data', 'Trousseau macOS'], [0, 'hex:1a45dfa3', 'mkv', 'video', 'Matroska / WebM'], [0, 'PAR1', 'parquet', 'data', 'Apache Parquet'], [0, 'ARROW1', 'arrow', 'data', 'Apache Arrow'], [0, 'Obj\x01', 'avro', 'data', 'Apache Avro'], [0, 'hex:894844460d0a1a0a', 'hdf5', 'data', 'HDF5'], [0, 'ORC', 'orc', 'data', 'Apache ORC'], [0, 'LevelDB', 'leveldb', 'data', 'LevelDB'], [0, 'hex:d9d9f7', 'cbor', 'data', 'CBOR étiqueté'],
  [0, 'hex:a3484bbe986c4aa9994c530a86d6487d41553321', 'a3x', 'managed', 'Script AutoIt compilé (.a3x)'], [0, 'Inno Setup Setup Data (', 'innosetup', 'archive', 'Données d’installation Inno Setup (setup-0)'], [0, 'hex:cafebabe', 'class', 'managed', 'Classe Java'], [0, 'hex:cafed00d', 'pack200', 'managed', 'Pack200 Java'], [0, 'hex:aced0005', 'javaser', 'data', 'Objet Java sérialisé'], [0, 'JAVA PROFILE 1.0', 'hprof', 'debug', 'Vidage de tas Java (HPROF)'], [0, 'FOR1', 'beam', 'managed', 'Module Erlang/Elixir (BEAM)'], [0, '\x1bLua', 'luac', 'managed', 'Bytecode Lua'], [0, '\x1bLJ', 'luajit', 'managed', 'Bytecode LuaJIT'], [0, '\x1bLuac', 'luac', 'managed', 'Bytecode Lua'], [0, 'RSLua', 'luac', 'managed', 'Lua'], [0, 'BC\xc0\xde', 'llvmbc', 'managed', 'Bitcode LLVM'], [0, 'hex:dec0170b', 'llvmbcw', 'managed', 'Bitcode LLVM enveloppé'], [0, 'ETIR', 'mrb', 'managed', 'Bytecode mruby 1.x (petit-boutiste)'], [0, 'RITE', 'mrb', 'managed', 'Bytecode mruby'], [0, 'YARB', 'yarb', 'managed', 'Bytecode Ruby (YARV)'], [0, 'OPCACHE', 'opcache', 'managed', 'Cache PHP OPcache'], [0, 'GDSC', 'gdc', 'game', 'Script Godot compilé'], [0, 'Caml1999', 'ocaml', 'managed', 'OCaml'], [0, 'hex:03f30d0a', 'pyc', 'managed', 'Bytecode Python 2.7'],
  [0, 'hex:89504e470d0a1a0a', 'png', 'image', 'Image PNG', 'image/png'], [0, 'hex:ffd8ff', 'jpeg', 'image', 'Image JPEG', 'image/jpeg'], [0, 'GIF8', 'gif', 'image', 'Image GIF', 'image/gif'], [0, 'BM', 'bmp', 'image', 'Image BMP'], [8, 'WEBP', 'webp', 'image', 'Image WebP'], [0, 'hex:49492a00', 'tiff', 'image', 'Image TIFF'], [0, 'hex:4d4d002a', 'tiff', 'image', 'Image TIFF'], [0, 'hex:00000100', 'ico', 'image', 'Icône Windows'], [0, 'hex:00000200', 'cur', 'image', 'Curseur Windows'], [0, 'icns', 'icns', 'image', 'Icônes Apple'], [0, '8BPS', 'psd', 'image', 'Photoshop'], [0, 'DDS ', 'dds', 'image', 'Texture DDS'], [0, 'hex:ab4b5458203131bb0d0a1a0a', 'ktx', 'image', 'Texture KTX'], [0, 'hex:ab4b5458203230bb0d0a1a0a', 'ktx', 'image', 'Texture KTX2'], [0, 'glTF', 'glb', 'model', 'Modèle glTF binaire (GLB)'], [0, 'hex:13aba15c', 'astc', 'image', 'Texture ASTC'], [0, 'PVR\x03', 'pvr', 'image', 'Texture PVR'], [0, 'qoif', 'qoi', 'image', 'Image QOI'], [40, ' EMF', 'emf', 'image', 'Métafichier amélioré Windows (EMF)'], [0, 'hex:d7cdc69a', 'wmf', 'image', 'Métafichier Windows (WMF, en-tête placeable)'], [4, 'ftypavif', 'avif', 'image', 'Image AVIF'], [4, 'ftypheic', 'heic', 'image', 'Image HEIC'], [0, 'hex:0000000c6a502020', 'jp2', 'image', 'JPEG 2000'],
  [0, 'ID3', 'mp3', 'audio', 'Audio MP3'], [0, 'OggS', 'ogg', 'audio', 'Ogg'], [0, 'fLaC', 'flac', 'audio', 'Audio FLAC'], [8, 'WAVE', 'wav', 'audio', 'Audio WAV'], [8, 'AVI ', 'avi', 'video', 'Vidéo AVI'], [4, 'ftyp', 'mp4', 'video', 'MP4 / QuickTime'], [0, 'FLV\x01', 'flv', 'video', 'Vidéo FLV'], [0, 'FWS', 'swf', 'web', 'Flash SWF'], [0, 'CWS', 'swf', 'web', 'Flash SWF compressé'], [0, 'ZWS', 'swf', 'web', 'Flash SWF (LZMA)'], [0, 'MThd', 'midi', 'audio', 'MIDI'], [0, '#!AMR', 'amr', 'audio', 'AMR'], [0, 'BKHD', 'bnk', 'game', 'Banque Wwise'], [0, 'RIFF', 'riff', 'data', 'Conteneur RIFF'], [0, 'FSB5', 'fsb', 'game', 'Banque FMOD'],
  [0, 'wOFF', 'woff', 'font', 'Police WOFF'], [0, 'wOF2', 'woff2', 'font', 'Police WOFF2'], [0, 'OTTO', 'otf', 'font', 'Police OpenType'], [0, 'hex:0001000000', 'ttf', 'font', 'Police TrueType'], [0, 'ttcf', 'ttc', 'font', 'Collection TrueType'],
  [0, 'hex:d4c3b2a1', 'pcap', 'network', 'Capture pcap'], [0, 'hex:a1b2c3d4', 'pcap', 'network', 'Capture pcap (gros-boutiste)'], [0, 'hex:4d3cb2a1', 'pcap', 'network', 'Capture pcap (ns)'], [0, 'hex:a1b23c4d', 'pcap', 'network', 'Capture pcap (ns)'], [0, 'hex:0a0d0d0a', 'pcapng', 'network', 'Capture pcapng'], [0, 'btsnoop\0', 'btsnoop', 'network', 'Journal Bluetooth HCI'], [0, 'snoop\0\0\0', 'snoop', 'network', 'Capture Solaris snoop'], [0, 'hex:52545353', 'etl', 'network', 'Microsoft NetMon'], [0, 'GMBU', 'netmon', 'network', 'Microsoft NetMon'],
  [0, 'hex:27051956', 'uimage', 'firmware', 'U-Boot uImage'], [0, 'hex:d00dfeed', 'dtb', 'firmware', 'Arbre de périphériques (DTB / FIT)'], [0, 'hsqs', 'squashfs', 'filesystem', 'SquashFS'], [0, 'sqsh', 'squashfs', 'filesystem', 'SquashFS gros-boutiste'], [0, 'hex:453dcd28', 'cramfs', 'filesystem', 'CramFS'], [0, 'hex:28cd3d45', 'cramfs', 'filesystem', 'CramFS gros-boutiste'], [0, 'hex:8519', 'jffs2', 'filesystem', 'JFFS2'], [0, 'hex:1985', 'jffs2', 'filesystem', 'JFFS2 gros-boutiste'], [0, 'UBI#', 'ubi', 'filesystem', 'Image UBI'], [0, 'hex:31181006', 'ubifs', 'filesystem', 'UBIFS'], [0, '-rom1fs-', 'romfs', 'filesystem', 'ROMFS'], [0, 'HDR0', 'trx', 'firmware', 'Micrologiciel TRX'], [0, 'hex:e9', 'esp', 'firmware', 'Image ESP8266/ESP32'], [0, 'UF2\n', 'uf2', 'firmware', 'Micrologiciel UF2'], [0, 'DfuSe', 'dfuse', 'firmware', 'DfuSe (STM32)'], [0, 'hex:7f454c46', 'elf', 'native', 'ELF'], [0, 'hex:5aa5f00f', 'ifd', 'firmware', 'Descripteur Flash Intel'], [16, 'hex:5aa5f00f', 'ifd', 'firmware', 'Flash Intel (descripteur IFD)'], [40, '_FVH', 'uefi', 'firmware', 'Volume de micrologiciel UEFI'], [0, 'VZ', 'te', 'native', 'Image TE (UEFI)'], [0, 'hex:bd9b7dfa', 'uefi', 'firmware', 'Capsule UEFI'], [0, 'hex:b9820910', 'amicap', 'firmware', 'Capsule AMI'], [0, 'IMG4', 'img4', 'firmware', 'Apple IMG4'], [0, 'hex:3031', 'x', 'unknown', '?'], [4, 'IM4P', 'im4p', 'firmware', 'Apple IM4P'], [0, '3gmI', 'img3', 'firmware', 'Apple IMG3'], [0, 'hex:27fb', 'lzmad', 'archive', 'LZMA D-Link'], [0, 'DUMA', 'duma', 'firmware', 'Micrologiciel'], [0, 'BRCM', 'brcm', 'firmware', 'Broadcom'], [0, 'OSRM', 'osrm', 'firmware', 'Micrologiciel'], [0, 'hex:55aa', 'optionrom', 'firmware', 'ROM optionnelle PCI'],
  [32769, 'CD001', 'iso', 'filesystem', 'Image ISO 9660'], [1080, 'hex:53ef', 'ext', 'filesystem', 'Système de fichiers ext2/3/4'], [54, 'FAT1', 'fat', 'filesystem', 'FAT12/16'], [82, 'FAT32', 'fat', 'filesystem', 'FAT32'], [3, 'NTFS    ', 'ntfs', 'filesystem', 'NTFS'], [3, 'EXFAT   ', 'exfat', 'filesystem', 'exFAT'], [1024, 'H+', 'hfsplus', 'filesystem', 'HFS+'], [1024, 'HX', 'hfsplus', 'filesystem', 'HFSX'], [32, 'NXSB', 'apfs', 'filesystem', 'APFS'], [0, 'XFSB', 'xfs', 'filesystem', 'XFS'], [65600, '_BHRfS_M', 'btrfs', 'filesystem', 'Btrfs'], [1024, 'hex:1020f5f2', 'f2fs', 'filesystem', 'F2FS'], [1024, 'hex:e2e1f5e0', 'erofs', 'filesystem', 'EROFS'], [0, 'koly', 'dmg', 'filesystem', 'Image disque Apple (DMG)'], [0, 'conectix', 'vhd', 'filesystem', 'Disque VHD'], [0, 'vhdxfile', 'vhdx', 'filesystem', 'Disque VHDX'], [0, 'KDMV', 'vmdk', 'filesystem', 'Disque VMDK'], [0, 'QFI\xfb', 'qcow2', 'filesystem', 'Disque QCOW2'], [64, 'hex:7f10dabe', 'vdi', 'filesystem', 'Disque VirtualBox VDI'], [0, 'MSWIM\0\0\0', 'wim', 'filesystem', 'Image Windows (WIM)'], [0, 'EVF\x09\x0d\x0a\xff\x00', 'ewf', 'filesystem', 'Image EnCase (E01)'], [0, 'AFF', 'aff', 'filesystem', 'Image forensique AFF'], [0, 'LUKS\xba\xbe', 'luks', 'crypto', 'Volume LUKS'], [3, '-FVE-FS-', 'bitlocker', 'crypto', 'Volume BitLocker'], [512, 'EFI PART', 'gpt', 'filesystem', 'Table de partitions GPT'], [510, 'hex:55aa', 'mbr', 'filesystem', 'Secteur d’amorçage MBR'],
  [0, '-----BEGIN', 'pem', 'crypto', 'Objet PEM'], [0, 'ssh-', 'sshpub', 'crypto', 'Clé publique SSH'], [0, 'openssh-key-v1', 'sshkey', 'crypto', 'Clé OpenSSH'], [0, 'PuTTY-User-Key-File', 'ppk', 'crypto', 'Clé PuTTY'], [0, 'Salted__', 'openssl', 'crypto', 'Données chiffrées OpenSSL (enc)'], [0, 'age-encryption.org/v1', 'age', 'crypto', 'Fichier chiffré age'], [0, 'hex:99010d04', 'pgp', 'crypto', 'Clé PGP'], [0, 'hex:feedfeed', 'jks', 'crypto', 'Magasin de clés Java (JKS)'], [0, 'hex:cececece', 'jceks', 'crypto', 'Magasin de clés JCEKS'], [0, 'hex:03d9a29a67fb4bb5', 'kdbx', 'crypto', 'Base KeePass 2'], [0, 'hex:03d9a29a65fb4bb5', 'kdb', 'crypto', 'Base KeePass 1'], [0, 'ANDROID BACKUP', 'ab', 'mobile', 'Sauvegarde Android'],
  [0, 'GGUF', 'gguf', 'model', 'Modèle GGUF'], [0, 'ggjt', 'ggml', 'model', 'Modèle GGML'], [0, 'lmgg', 'ggml', 'model', 'Modèle GGML'], [4, 'TFL3', 'tflite', 'model', 'Modèle TensorFlow Lite'], [0, 'hex:0800120f', 'onnx', 'model', 'Modèle ONNX'], [0, '\x93NUMPY', 'npy', 'model', 'Tableau NumPy'], [0, 'hex:8002', 'pickle', 'data', 'Pickle Python 2'], [0, 'hex:8003', 'pickle', 'data', 'Pickle Python 3'], [0, 'hex:8004', 'pickle', 'data', 'Pickle Python 4'], [0, 'hex:8005', 'pickle', 'data', 'Pickle Python 5'],
  [0, 'UnityFS', 'unityfs', 'game', 'AssetBundle Unity'], [0, 'UnityWeb', 'unityfs', 'game', 'AssetBundle Unity Web'], [0, 'UnityRaw', 'unityfs', 'game', 'AssetBundle Unity'], [0, 'hex:af1bb1fa', 'il2cpp', 'game', 'Métadonnées IL2CPP (global-metadata.dat)'], [0, 'GDPC', 'pck', 'game', 'Paquet Godot (PCK)'], [0, 'NES\x1a', 'ines', 'game', 'Cartouche NES (iNES)'], [260, 'hex:ceed6666cc0d000b', 'gb', 'game', 'ROM Game Boy'], [4, 'hex:24ffae51', 'gba', 'game', 'ROM Game Boy Advance'], [256, 'SEGA', 'md', 'game', 'ROM Mega Drive'], [0, 'hex:80371240', 'n64', 'game', 'ROM Nintendo 64'], [0, 'hex:37804012', 'n64', 'game', 'ROM Nintendo 64 (v64)'], [0, 'hex:40123780', 'n64', 'game', 'ROM Nintendo 64 (n64)'], [0, 'PS-X EXE', 'psx', 'game', 'Exécutable PlayStation'], [0, '\0PSF', 'sfo', 'game', 'PARAM.SFO'], [0, 'SCE\0', 'self', 'game', 'SELF PlayStation'], [0, 'XBEH', 'xbe', 'game', 'Exécutable Xbox'], [0, 'XEX2', 'xex', 'game', 'Exécutable Xbox 360'], [0, 'NRO0', 'nro', 'game', 'Nintendo Switch NRO'], [0, 'NSO0', 'nso', 'game', 'Nintendo Switch NSO'], [16, 'NRO0', 'nro', 'game', 'Nintendo Switch NRO'], [0, 'PFS0', 'pfs0', 'game', 'Nintendo Switch NSP'], [256, 'HEAD', 'xci', 'game', 'Nintendo Switch XCI'], [256, 'NCSD', 'ncsd', 'game', 'Nintendo 3DS'], [256, 'NCCH', 'ncch', 'game', 'Nintendo 3DS NCCH'], [0, 'hex:c1832a9e', 'uasset', 'game', 'Asset Unreal Engine'], [0, 'VPK', 'vpk', 'game', 'Paquet Valve'], [0, 'hex:3412aa55', 'vpk', 'game', 'Paquet Valve VPK'], [0, 'BSA\0', 'bsa', 'game', 'Archive Bethesda'], [0, 'RPGMVP', 'rpgmv', 'game', 'RPG Maker'], [0, 'RGSSAD', 'rgss', 'game', 'Archive RPG Maker'], [0, 'PACK', 'pak', 'game', 'Paquet Quake'],
  [0, 'hex:7801', 'zlib', 'archive', 'Flux zlib'], [0, 'hex:789c', 'zlib', 'archive', 'Flux zlib'], [0, 'hex:78da', 'zlib', 'archive', 'Flux zlib'], [0, 'hex:be0e31', 'wxapkg', 'mobile', 'Mini-programme WeChat'], [0, 'V1MMWX', 'wxapkgenc', 'mobile', 'Mini-programme WeChat chiffré'], [0, 'hex:4b4c4d', 'klm', 'x' as any, '?'], [0, 'MAGE', 'x', 'unknown', '?'], [0, 'Cr24', 'crx', 'web', 'Extension Chrome (CRX)'], [0, 'hex:04000000', 'asar?', 'unknown', '?'], [0, 'IWAD', 'wad', 'game', 'Doom WAD'], [0, 'PWAD', 'wad', 'game', 'Doom WAD'], [0, 'FORM', 'iff', 'data', 'Conteneur IFF'], [4, 'LfLe', 'evt', 'data', 'Journal Windows (EVT)'], [0, 'hex:7f43454c', 'cel', 'data', 'CEL'], [0, 'DICM', 'dicom', 'data', 'DICOM'], [128, 'DICM', 'dicom', 'data', 'Image DICOM'], [0, 'hex:feedface', 'macho', 'native', 'Mach-O'], [0, 'WOW64', 'x', 'unknown', '?'], [0, 'hex:ce0ea5', 'x', 'unknown', '?'], [0, 'GBL ', 'gbl', 'firmware', 'Gecko Bootloader'], [0, 'hex:eb17a603', 'gbl', 'firmware', 'Image GBL Silicon Labs'], [0, 'hex:0ff0ad0b', 'x', 'unknown', '?'], [0, 'cuda', 'cubin', 'native', 'CUDA'], [0, 'hex:50ed55ba', 'fatbin', 'native', 'Fatbin NVIDIA'], [0, '__CLANG_OFFLOAD_BUNDLE__', 'offload', 'native', 'Paquet Clang offload'], [0, 'hex:03022307', 'spirv', 'native', 'SPIR-V'], [0, 'DXBC', 'dxbc', 'native', 'Shader DirectX compilé'], [0, 'MTLB', 'metallib', 'native', 'Bibliothèque Metal'], [0, 'hex:23424153', 'x', 'unknown', '?'],
];
SIGS.push([0, 'PARE', 'parquet', 'data', 'Apache Parquet chiffré']);
SIGS.push(
  [0, 'cook\0\0', 'cookies', 'data', 'Cookies Safari'], [0, 'ASL DB', 'asl', 'data', 'Journal Apple (ASL)'], [0, '\0mlocate', 'mlocate', 'data', 'Base mlocate'], [0, 'Client UrlCache MMF', 'msiecf', 'data', 'Historique Internet Explorer (index.dat)'], [0, 'TZif', 'tzif', 'data', 'Fuseau horaire (TZif)'], [0, 'utmpx-1.00', 'utmp', 'data', 'Sessions utmpx macOS'], [0, 'LPKSHHRH', 'journal', 'data', 'Journal systemd'],
  [0, 'hex:ff060000734e61507059', 'snappy', 'archive', 'Flux Snappy encadré'],
);
const compiled = SIGS.filter((s) => s[3] !== 'unknown' && (s[3] as string) !== 'x').map(([off, pat, type, category, desc, mime]) => {
  const hex = pat.startsWith('hex:');
  const bytes = hex ? Buffer.from(pat.slice(4).replace(/\?\?/g, '00'), 'hex') : Buffer.from(pat, 'latin1');
  return { off, bytes, type, category, desc, mime };
}).sort((a, b) => b.bytes.length - a.bytes.length);

const PYMAGIC: [number, string][] = [[3390, '3.7'], [3413, '3.8'], [3425, '3.9'], [3439, '3.10'], [3495, '3.11'], [3531, '3.12'], [3571, '3.13'], [3627, '3.14'], [3680, '3.15']];
export function pythonVersion(magic: number): string | null {
  if (magic >= 62000 && magic <= 62300) return '2.7';
  if (magic < 3000 || magic > 3800) return null;
  for (const [m, v] of PYMAGIC) if (magic <= m) return v;
  return '3.15+';
}

/** Table des symboles à sa place : un vrai objet COFF, même sans extension. */
const coffSane = (b: Uint8Array) => { const d = new DataView(b.buffer, b.byteOffset, b.length), sp = d.getUint32(8, true), n = d.getUint32(12, true); return n > 0 && n < 1e6 && sp >= 20 && sp + n * 18 + 4 <= b.length && sp + n * 18 + d.getUint32(sp + n * 18, true) === b.length; };
/** Premier en-tête TAR valide (somme de contrôle), même sans « ustar ». */
const tarHeader = (b: Uint8Array): boolean => { if (b.length < 1024 || !b[0]) return false; let s = 0; for (let i = 0; i < 512; i++) s += i >= 148 && i < 156 ? 32 : b[i]; const t = String.fromCharCode(...b.subarray(148, 156)).replace(/\0.*/s, '').trim(); return /^[0-7]{3,7}$/.test(t) && parseInt(t, 8) === s && /^[0-7 ]{6,7}/.test(String.fromCharCode(...b.subarray(100, 107))); };
/** Nature d'un contenu ; ne lève jamais d'erreur, même sur des données abîmées. */
export function identify(b: Uint8Array, name = ''): Ident { try { return identifyRaw(b, name); } catch { return { type: 'data', category: 'unknown', desc: 'Données binaires (en-têtes incohérents)' }; } }
function identifyRaw(b: Uint8Array, name: string): Ident {
  if (isObjectArchive(b)) return { type: 'ar', category: 'native', desc: `Bibliothèque statique (${archiveObjects(b).length} objets)`, mime: 'application/x-archive' };
  const ext = name.toLowerCase().match(/\.([a-z0-9]+)$/)?.[1] ?? '';
  // Pieds de fichier : ils priment sur le début, qui n'est qu'un bloc de données
  if (b.length > 512 && Buffer.from(b.subarray(b.length - 512, b.length - 508)).toString('latin1') === 'koly') return { type: 'dmg', category: 'filesystem', desc: 'Image disque Apple (DMG)' };
  if (b.length > 512 && Buffer.from(b.subarray(b.length - 512, b.length - 504)).toString('latin1') === 'conectix') return { type: 'vhd', category: 'filesystem', desc: 'Disque VHD' };
  if (b.length > 1024 && b[0] === 0x45 && b[1] === 0x52 && b[512] === 0x50 && b[513] === 0x4d) return { type: 'apm', category: 'filesystem', desc: 'Disque à table de partitions Apple' };
  // Bytecode OCaml en pied de fichier ; un exécutable natif « -custom » reste natif
  if (isOcamlExe(b) && !(b[0] === 0x4d && b[1] === 0x5a) && !(b[0] === 0x7f && b[1] === 0x45) && !/^(feedfac[ef]|c[ef]faedfe|cafebabe)$/.test(Buffer.from(b.subarray(0, 4)).toString('hex'))) return { type: 'ocaml', category: 'managed', desc: 'Exécutable bytecode OCaml (ocamlrun)' };
  if (b.length > 4096 && b[0] === 0x73 && b[1] === 0x70 && b[2] === 0x72 && b[3] === 0x73 && b[4] === 0 && b[7] === 3) return { type: 'sparseimage', category: 'filesystem', desc: 'Image disque Apple clairsemée' };
  { const v = vendorKind(Buffer.from(b.buffer, b.byteOffset, b.length)); if (v) return { type: v.type, category: /^(minifs|partclone|btrfsstream|uzip)$/.test(v.type) ? 'filesystem' : v.type === 'xalz' ? 'archive' : 'firmware', desc: v.desc }; }
  if (isSquash(b)) return { type: 'squashfs', category: 'filesystem', desc: 'SquashFS' };
  if (b.length > 200 && b[128] === 0x44 && b[129] === 0x49 && b[130] === 0x43 && b[131] === 0x4d) return { type: 'dicom', category: 'data', desc: 'Image DICOM' };
  if (!b.length) return { type: 'empty', category: 'unknown', desc: 'Fichier vide' };
  if (isPe(b)) {
    const bin = new Bin(b), pe = bin.u32(0x3c), opt = pe + 24, is64 = bin.u16(opt) === 0x20b, clr = opt + (is64 ? 112 : 96) + 14 * 8, sub = bin.u16(opt + 68), ch = bin.u16(pe + 22);
    const nd = bin.u32(opt + (is64 ? 108 : 92));
    const net = nd > 14 && bin.has(clr, 4) && bin.u32(clr) !== 0;
    return { type: net ? 'dotnet' : 'pe', category: net ? 'managed' : 'native', desc: `${net ? 'Assemblage .NET' : ch & 0x2000 ? 'Bibliothèque Windows (DLL)' : sub === 1 ? 'Pilote Windows' : sub >= 10 && sub <= 13 ? 'Image EFI' : 'Exécutable Windows'} PE32${is64 ? '+' : ''}`, mime: 'application/vnd.microsoft.portable-executable' };
  }
  if (b.length > 16384 && b[4096] === 0x67 && b[4097] === 0x44 && b[4098] === 0x6c && b[4099] === 0x61) return { type: 'super', category: 'firmware', desc: 'Partitions dynamiques Android (super)' };
  if (b[0] === 0x4d && b[1] === 0x5a && b.length > 64) {
    const o = new DataView(b.buffer, b.byteOffset).getUint32(0x3c, true);
    const s = o + 2 < b.length ? String.fromCharCode(b[o], b[o + 1]) : '';
    return s === 'NE' ? { type: 'ne', category: 'native', desc: 'Exécutable Windows 16 bits (NE)' } : s === 'LE' || s === 'LX' ? { type: 'le', category: 'native', desc: 'Exécutable LE/LX (VxD, OS/2)' } : { type: 'mz', category: 'native', desc: 'Exécutable DOS (MZ)' };
  }
  if (isElf(b)) { const bin = new Bin(b, b[5] !== 2), t = bin.u16(16), m = bin.u16(18); if (m === 190 || m === 224) return { type: 'gpuobj', category: 'native', desc: m === 190 ? 'Code CUDA (cubin)' : 'Code GPU AMD (HSA)', mime: 'application/x-elf' }; return { type: 'elf', category: 'native', desc: `ELF ${b[4] === 2 ? 64 : 32} bits ${['', 'objet', 'exécutable', 'partagé/PIE', 'core dump'][t] ?? ''} (machine ${m})`, mime: 'application/x-elf' }; }
  { const z = Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 2048)).toString('latin1'); if (/^\d{2,9}:\d+:/.test(z) && /\d+:(version|intercepted|client_conn|server_conn|request)[;,]/.test(z)) return { type: 'mitm', category: 'network', desc: 'Capture mitmproxy' }; }
  if (isFat(b)) return { type: 'macho', category: 'native', desc: 'Mach-O universel' };
  if (isMacho(b)) return { type: 'macho', category: 'native', desc: 'Mach-O' };
  // Python
  if (b.length > 16 && b[2] === 0x0d && b[3] === 0x0a) { const v = pythonVersion(b[0] | (b[1] << 8)); if (v) return { type: 'pyc', category: 'managed', desc: `Bytecode Python ${v}` }; }
  // Dart / Android spécifiques
  if (b.length > 8 && b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78 && b[3] === 0x0a) return { type: 'dex', category: 'mobile', desc: `Dalvik DEX ${String.fromCharCode(b[4], b[5], b[6])}` };
  // ASAR : en-tête Pickle
  if (b.length > 16 && b[0] === 4 && !b[1] && !b[2] && !b[3]) { const dv = new DataView(b.buffer, b.byteOffset); const n = dv.getUint32(12, true); if (n > 10 && n < b.length && b[16] === 0x7b) return { type: 'asar', category: 'archive', desc: 'Archive ASAR (Electron)' }; }
  if (isNds(b)) return { type: 'nds', category: 'game', desc: 'ROM Nintendo DS' };
  if (isSmd(b)) return { type: 'md', category: 'game', desc: 'ROM Mega Drive (copie SMD entrelacée)' };
  if (isBink(b)) return { type: 'bink', category: 'video', desc: b[0] === 0x4b ? 'Vidéo Bink 2' : 'Vidéo Bink' };
  if (isVkCache(b)) return { type: 'vkcache', category: 'data', desc: 'Cache de pipelines Vulkan' };
  if (isLabview(b)) return { type: 'labview', category: 'data', desc: labviewDesc(b) };
  if (isOneNote(b)) return { type: 'onenote', category: 'document', desc: 'Document OneNote (section .one)' };
  // safetensors
  if (b.length > 16 && b[8] === 0x7b && b[9] === 0x22) { const n = Number(new DataView(b.buffer, b.byteOffset).getBigUint64(0, true)); if (n > 2 && n < b.length) return { type: 'safetensors', category: 'model', desc: 'Modèle safetensors' }; }
  for (const s of compiled) {
    if (s.bytes.length < 3 && s.off < 100 && !['gzip', 'zlib', 'bmp', 'esp', 'jffs2', 'optionrom', 'cpio', 'pickle', 'mbr', 'compress', 'arj', 'te'].includes(s.type)) { /* signatures courtes acceptées ci-dessous */ }
    if (s.off + s.bytes.length > b.length) continue;
    let ok = true;
    for (let i = 0; i < s.bytes.length; i++) if (b[s.off + i] !== s.bytes[i]) { ok = false; break; }
    if (!ok) continue;
    if (s.type === 'zip') return zipKind(b, name);
    if (s.type === 'ole') return oleKind(b, name);
    if (s.type === 'class') { const maj = (b[6] << 8) | b[7]; if (maj < 45) continue; return { type: 'class', category: 'managed', desc: `Classe Java ${maj >= 49 ? maj - 44 : '1.' + (maj - 44)}` }; }
    if (s.type === 'esp') { if (b.length < 24 || b[1] > 16 || b[2] > 3) continue; }
    if (s.type === 'mbr') { if (b.length < 512 || b.length % 512 || !(b[446] === 0x80 || b[446] === 0)) continue; }
    if (s.type === 'optionrom' && (b[2] === 0 || b[2] * 512 > b.length + 65536)) continue;
    if (s.type === 'cpio' && s.bytes.length === 2 && ext !== 'cpio') continue;
    if (s.type === 'zlib' && ((b[0] << 8) | b[1]) % 31) continue;
    if (s.type === 'bmp' && (b.length < 26 || new DataView(b.buffer, b.byteOffset).getUint32(2, true) > b.length * 2)) continue;
    // Signatures de trois lettres qu'un texte ordinaire peut porter : contrôle de la structure qui suit
    if (s.type === 'mp3' && b[0] === 0x49 && !(b.length > 10 && b[3] >= 2 && b[3] <= 4 && b[4] < 0xff && b[6] < 0x80 && b[7] < 0x80 && b[8] < 0x80 && b[9] < 0x80)) continue;
    if (s.type === 'swf') { const len = b.length >= 8 ? new DataView(b.buffer, b.byteOffset).getUint32(4, true) : 0; if (!(b.length > 8 && b[3] >= 1 && b[3] <= 64 && len >= 21 && len <= 1 << 30 && (b[0] !== 0x43 || b[8] === 0x78) && (b[0] !== 0x5a || b.length <= 12 || b[12] === 0x5d))) continue; }
    if (s.type === 'bzip2' && !(b.length >= 10 && b[3] >= 0x31 && b[3] <= 0x39 && /^(314159265359|177245385090)$/.test(Buffer.from(b.buffer, b.byteOffset + 4, 6).toString('hex')))) continue;
    if (s.type === 'lha' && !(b.length > 21 && b[6] === 0x2d)) continue;
    if (s.type === 'orc' && !(b.length > 16 && b[b.length - 4] === 0x4f && b[b.length - 3] === 0x52 && b[b.length - 2] === 0x43)) continue;
    // EMF : premier enregistrement EMR_HEADER (type 1) assez long pour porter la signature
    if (s.type === 'emf' && !(b[0] === 1 && b[1] === 0 && b[2] === 0 && b[3] === 0 && new DataView(b.buffer, b.byteOffset).getUint32(4, true) >= 88)) continue;
    if (s.type === 'ico' && (b.length < 22 || b[4] === 0)) continue;
    if (s.type === 'jffs2' && !(b[2] === 1 || b[2] === 2 || b[3] === 1 || b[3] === 2 || b[2] === 3) ) continue;
    if (s.type === 'arj' && ext !== 'arj') continue;
    if (s.type === 'te' && b.length < 40) continue;
    if (s.type === 'pickle' && b[b.length - 1] !== 0x2e) continue;
    if (s.type === 'ttf' && ext && !/ttf|otf|tte/.test(ext) && b[4] === 0 && b[5] === 0) continue;
    if (s.type === 'axml' && b.length < 8) continue;
    if (s.type === 'gzip' && b[2] !== 8) continue;
    if (s.type === 'pyc' ) return { type: 'pyc', category: 'managed', desc: s.desc };
    if (s.type === 'uefi' && s.off === 40 && b.length < 72) continue;
    return { type: s.type, category: s.category, desc: s.desc, mime: s.mime };
  }
  if (isBigObj(b) || (isCoffObject(b) && (/^(obj|o|lib)$/.test(ext) || coffSane(b)))) return { type: 'coff', category: 'native', desc: 'Objet COFF' };
  if (isDol(b)) return { type: 'dol', category: 'native', desc: 'Exécutable GameCube / Wii (DOL)' };
  if (b.length > 8 && b[0] === 0 && b[1] === 0 && b[2] === 3 && b[3] === 0xf3) return { type: 'hunk', category: 'native', desc: 'Exécutable Amiga (Hunk)' };
  if (b.length > 40 && Buffer.from(b.buffer, b.byteOffset, 8).toString('latin1') === 'Joy!peff') return { type: 'pef', category: 'native', desc: 'Exécutable Mac OS classique (PEF)' };
  { const x = Buffer.from(b.buffer, b.byteOffset, b.length), mx = minixVersion(x); if (mx) return { type: 'minix', category: 'filesystem', desc: `Système de fichiers Minix ${mx.v}` }; const uf = ufsAt(x); if (uf) return { type: 'ufs', category: 'filesystem', desc: `Système de fichiers UFS${uf.v}` }; if (lvmAt(x) >= 0) return { type: 'lvm2', category: 'filesystem', desc: 'Volume physique LVM2' }; if (isYaffs(x)) return { type: 'yaffs', category: 'filesystem', desc: 'Système de fichiers YAFFS' }; }
  if (b.length > 40 && b[0] === 0x14 && b[5] === 0x0b && new DataView(b.buffer, b.byteOffset).getUint32(1) < Math.min(b.length + 1, 65536) && new DataView(b.buffer, b.byteOffset).getUint32(1) > 17) return { type: 'bsm', category: 'data', desc: 'Audit BSM' };
  if (tarHeader(b)) return { type: 'tar', category: 'archive', desc: 'Archive TAR (ancien format)' };
  if (isArc(b)) return { type: 'arc', category: 'archive', desc: 'Archive ARC' };
  if (b.length < 1 << 25) { const c = cortexM(b); if (c) return { type: 'cortexm', category: 'firmware', desc: `Micrologiciel Cortex-M (base 0x${c.base.toString(16)})` }; }
  return textKind(b, ext);
}

function zipKind(b: Uint8Array, name: string): Ident {
  const s = Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 1 << 20)).toString('latin1');
  const tail = Buffer.from(b.buffer, b.byteOffset + Math.max(0, b.length - (4 << 20)), Math.min(b.length, 4 << 20)).toString('latin1');
  const has = (n: string) => tail.includes(n) || s.includes(n);
  if (has('AndroidManifest.xml') && (has('classes.dex') || has('resources.arsc'))) return { type: 'apk', category: 'mobile', desc: has('BundleConfig.pb') ? 'Android App Bundle (AAB)' : 'Application Android (APK)', mime: 'application/vnd.android.package-archive' };
  if (has('base/manifest/AndroidManifest.xml')) return { type: 'aab', category: 'mobile', desc: 'Android App Bundle (AAB)' };
  if (has('toc.pb') && has('.apk')) return { type: 'apks', category: 'mobile', desc: 'Jeu d’APK (APKS)' };
  if (has('manifest.json') && has('.apk') && /\.(xapk|apkm)$/i.test(name)) return { type: 'apks', category: 'mobile', desc: 'XAPK / APKM' };
  if (/Payload\/[^/]+\.app\//.test(s) || /Payload\/[^/]+\.app\//.test(tail)) return { type: 'ipa', category: 'mobile', desc: 'Application iOS (IPA)' };
  if (has('module.json') && has('ets/modules.abc') || /\.(hap|hsp|app)$/i.test(name) && has('pack.info')) return { type: 'hap', category: 'mobile', desc: 'Application HarmonyOS (HAP)' };
  if (has('[Content_Types].xml')) { if (has('word/')) return { type: 'docx', category: 'document', desc: 'Document Word (OOXML)' }; if (has('xl/')) return { type: 'xlsx', category: 'document', desc: 'Classeur Excel (OOXML)' }; if (has('ppt/')) return { type: 'pptx', category: 'document', desc: 'Présentation PowerPoint (OOXML)' }; if (has('.nuspec')) return { type: 'nupkg', category: 'managed', desc: 'Paquet NuGet' }; if (has('AppxManifest.xml')) return { type: 'appx', category: 'archive', desc: 'Paquet Windows (APPX/MSIX)' }; if (has('extension.vsixmanifest')) return { type: 'vsix', category: 'archive', desc: 'Extension VS Code (VSIX)' }; return { type: 'ooxml', category: 'document', desc: 'Conteneur OPC' }; }
  if (has('META-INF/MANIFEST.MF') && (has('.class') || /\.(jar|war|ear)$/i.test(name))) return { type: has('WEB-INF/') ? 'war' : 'jar', category: 'managed', desc: has('WEB-INF/') ? 'Application web Java (WAR)' : 'Archive Java (JAR)', mime: 'application/java-archive' };
  if (has('.dist-info/') || has('.egg-info/') || /\.whl$/i.test(name)) return { type: 'whl', category: 'managed', desc: 'Paquet Python (wheel)' };
  if (has('mimetypeapplication/epub')) return { type: 'epub', category: 'document', desc: 'Livre EPUB' };
  if (has('mimetypeapplication/vnd.oasis')) return { type: 'odf', category: 'document', desc: 'Document OpenDocument' };
  if (has('manifest.json') && /\.(xpi|crx)$/i.test(name)) return { type: 'xpi', category: 'web', desc: 'Extension de navigateur' };
  if (has('archive/data.pkl') || has('/data.pkl')) return { type: 'pt', category: 'model', desc: 'Modèle PyTorch' };
  if (has('trace.trace') || has('test.trace')) return { type: 'pwtrace', category: 'web', desc: 'Trace Playwright' };
  if (has('metadata') && has('logic-1') && /\.sr$/i.test(name) || (has('metadata') && has('logic-1-1'))) return { type: 'sigrok', category: 'data', desc: 'Capture d’analyseur logique (sigrok)' };
  if (/\.saz$/i.test(name) || has('raw/1_c.txt')) return { type: 'saz', category: 'network', desc: 'Capture Fiddler (SAZ)' };
  if (/\.npz$/i.test(name)) return { type: 'npz', category: 'model', desc: 'Archive NumPy' };
  return { type: 'zip', category: 'archive', desc: 'Archive ZIP', mime: 'application/zip' };
}
function oleKind(b: Uint8Array, name: string): Ident {
  const s = Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 4 << 20));
  const w = (t: string) => s.includes(Buffer.from(t, 'utf16le'));
  if (/\.ms[ip]$/i.test(name) || w('䡀')) return { type: 'msi', category: 'archive', desc: 'Installeur Windows (MSI)' };
  if (w('__properties_version1.0')) return { type: 'msg', category: 'document', desc: 'Message Outlook (MSG)' };
  if (w('WordDocument')) return { type: 'doc', category: 'document', desc: 'Document Word 97-2003' };
  if (w('Workbook') || w('Book')) return { type: 'xls', category: 'document', desc: 'Classeur Excel 97-2003' };
  if (w('PowerPoint Document')) return { type: 'ppt', category: 'document', desc: 'PowerPoint 97-2003' };
  if (w('EncryptedPackage')) return { type: 'ooxmlenc', category: 'document', desc: 'Document Office chiffré' };
  return { type: 'ole', category: 'document', desc: 'Document composé OLE2' };
}
function textKind(b: Uint8Array, ext: string): Ident {
  const n = Math.min(b.length, 8192);
  if (b[0] === 0xff && b[1] === 0xfe) return { type: 'utf16', category: 'text', desc: 'Texte UTF-16 LE' };
  if (b[0] === 0xfe && b[1] === 0xff) return { type: 'utf16', category: 'text', desc: 'Texte UTF-16 BE' };
  let ctl = 0;
  for (let i = 0; i < n; i++) { const c = b[i]; if (c === 0 || (c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12 && c !== 27)) ctl++; }
  if (ctl > n * 0.01) return { type: 'data', category: 'unknown', desc: 'Données binaires' };
  const s = Buffer.from(b.buffer, b.byteOffset, n).toString('utf8').replace(/^﻿/, ''), t = s.trimStart();
  const T = (type: string, desc: string, category: Category = 'script'): Ident => ({ type, category, desc });
  if (/^\d{2,9}:/.test(t) && /\d+:(version|intercepted|client_conn|server_conn|request)[;,]/.test(s)) return T('mitm', 'Capture mitmproxy', 'network');
  if (/"qlog_(version|format)"\s*:/.test(s.slice(0, 4000))) return T('qlog', 'Trace QUIC / HTTP3 (qlog)', 'network');
  if (/^:[0-9A-Fa-f]{8,}\r?$/m.test(t.slice(0, 80)) && /^:/.test(t)) return T('ihex', 'Intel HEX', 'firmware');
  if (/^S0[0-9A-Fa-f]{6,}/.test(t)) return T('srec', 'Motorola S-record', 'firmware');
  if (/^WARC\/[01]\./.test(t)) return T('warc', 'Archive web (WARC)', 'archive');
  if (/^\$(date|version|timescale|comment|scope)\b[\s\S]{0,6000}\$end/.test(t)) return T('vcd', 'Capture de signaux (VCD)', 'data');
  if (/^\s*(\/\/[^\n]*\n\s*)*\.version\s+\d+\.\d+[\s\S]{0,400}\.target\s+sm_/.test(t)) return T('ptx', 'Code CUDA PTX', 'native');
  if (/^#!.*\b(python)/.test(t) || ext === 'py') return T('python', 'Script Python');
  if (/^#!.*\b(node|deno|bun)/.test(t)) return T('js', 'Script JavaScript', 'web');
  if (/^#!.*sh\b/.test(t) || /^(sh|bash|zsh)$/.test(ext)) return T('shell', 'Script shell');
  if (/^#!/.test(t)) return T('script', 'Script');
  if (/^<\?php/.test(t)) return T('php', 'Script PHP', 'web');
  if (/^<!doctype html|^<html/i.test(t)) return T('html', 'Page HTML', 'web');
  if (/^<\?xml[\s\S]{0,400}<plist|^<!DOCTYPE plist|^<plist/.test(t)) return T('plist', 'Plist XML Apple', 'data');
  if (/^<\?xml[\s\S]{0,400}<svg|^<svg/.test(t)) return T('svg', 'Image SVG', 'image');
  if (/^</.test(t) && /^<\?xml|^<[a-zA-Z][\w:-]*[\s>]/.test(t)) return T('xml', 'Document XML', 'data');
  if (/^(node=\S+ )?type=[A-Z_0-9]+(\[\d+\])? msg=audit\(\d+\.\d+:\d+\):/.test(t)) return T('auditd', 'Journal d’audit Linux (auditd)', 'data');
  if (/^[[{]/.test(t)) {
    if (isK8sAudit(s)) return T('k8saudit', 'Journal d’audit Kubernetes', 'data');
    if (/"log"\s*:\s*\{[\s\S]{0,200}"entries"|"log"\s*:\s*\{[\s\S]{0,120}"version"/.test(t) || ext === 'har') return T('har', 'Capture HAR', 'network');
    if (/"(openapi|swagger)"\s*:/.test(t)) return T('openapi', 'Contrat OpenAPI', 'web');
    if (/"bug_type"\s*:/.test(t)) return T('ips', 'Rapport de plantage Apple (.ips)', 'debug');
    if (/"version"\s*:\s*3[\s\S]{0,4000}"mappings"|"mappings"\s*:/.test(t) && ext === 'map') return T('sourcemap', 'Carte de sources', 'web');
    if (/"__schema"\s*:/.test(t)) return T('graphql', 'Schéma GraphQL (introspection)', 'web');
    return T('json', 'JSON', 'data');
  }
  if (/^Incident Identifier:|^Process:\s+\S+ \[\d+\]/m.test(t)) return T('crash', 'Rapport de plantage', 'debug');
  if (/^(WEBVTT|#EXTM3U)/.test(t)) return T('playlist', 'Liste de lecture', 'data');
  if (/^Windows Registry Editor|^REGEDIT4/.test(t)) return T('reg', 'Export de registre Windows', 'data');
  if (/^From \S+@?\S* .*\d{4}\r?\n/.test(t)) return T('mbox', 'Boîte de messages (mbox)', 'document');
  if (/^From: |^Received: |^Return-Path: |^MIME-Version:/m.test(t.slice(0, 600)) || ext === 'eml') return T('eml', 'Message électronique', 'document');
  if (/^(openapi|swagger):/m.test(t)) return T('openapi', 'Contrat OpenAPI (YAML)', 'web');
  if (/^\s*(type|schema|interface|enum|input|union|scalar|directive)\s+\w+[\s\S]*\{/.test(t) && (ext === 'graphql' || ext === 'gql')) return T('graphql', 'Schéma GraphQL', 'web');
  const E: Record<string, [string, string, Category]> = { js: ['js', 'JavaScript', 'web'], mjs: ['js', 'JavaScript', 'web'], cjs: ['js', 'JavaScript', 'web'], ts: ['ts', 'TypeScript', 'web'], css: ['css', 'CSS', 'web'], ps1: ['powershell', 'Script PowerShell', 'script'], psm1: ['powershell', 'Module PowerShell', 'script'], bat: ['batch', 'Script batch', 'script'], cmd: ['batch', 'Script batch', 'script'], vbs: ['vbs', 'Script VBScript', 'script'], vba: ['vba', 'Macro VBA', 'script'], lua: ['lua', 'Script Lua', 'script'], rb: ['ruby', 'Script Ruby', 'script'], pl: ['perl', 'Script Perl', 'script'], smali: ['smali', 'Smali', 'mobile'], java: ['java', 'Source Java', 'script'], kt: ['kotlin', 'Source Kotlin', 'script'], c: ['c', 'Source C', 'script'], h: ['c', 'En-tête C', 'script'], cpp: ['cpp', 'Source C++', 'script'], rs: ['rust', 'Source Rust', 'script'], go: ['go', 'Source Go', 'script'], cs: ['csharp', 'Source C#', 'script'], sol: ['solidity', 'Source Solidity', 'script'], yar: ['yara', 'Règles YARA', 'data'], yara: ['yara', 'Règles YARA', 'data'], ini: ['ini', 'Configuration', 'data'], toml: ['toml', 'TOML', 'data'], yml: ['yaml', 'YAML', 'data'], yaml: ['yaml', 'YAML', 'data'], csv: ['csv', 'CSV', 'data'], map: ['sourcemap', 'Carte de sources', 'web'], wat: ['wat', 'WebAssembly texte', 'managed'], il: ['il', 'CIL', 'managed'], asm: ['asm', 'Assembleur', 'script'], s: ['asm', 'Assembleur', 'script'], ptx: ['ptx', 'Assembleur NVIDIA PTX', 'native'] };
  if (E[ext]) return { type: E[ext][0], category: E[ext][2], desc: E[ext][1] };
  if (/^(0x)?[0-9a-fA-F]{40,}\s*$/.test(t) && /^(0x)?(60|5f|36|33|34|3d|73|7f)/.test(t)) return T('evm', 'Bytecode EVM (hexadécimal)', 'managed');
  if (/\b(function|const|let|var|import|export|=>)\b/.test(t) && /[{};]/.test(t) && /(function\s*\(|=>|require\(|webpack|module\.exports|document\.|window\.)/.test(t)) return T('js', 'JavaScript', 'web');
  return { type: 'text', category: 'text', desc: 'Texte' };
}
