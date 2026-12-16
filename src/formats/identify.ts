// Format identification: more than 250 signatures, without any external tool.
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
import { isK8sAudit } from './auditlog.ts';
import { plural } from '../util/cut.ts';
import { pickleOps } from './pickleops.ts';
import { binaryModelKind, protoKind, textModelKind } from './modelkind.ts';
import { kernelKind } from './linuxkind.ts';
import { isMhtml } from '../web/saved.ts';

export type Category = 'native' | 'managed' | 'mobile' | 'archive' | 'firmware' | 'filesystem' | 'document' | 'image' | 'audio' | 'video' | 'font' | 'script' | 'web' | 'data' | 'network' | 'crypto' | 'model' | 'game' | 'debug' | 'text' | 'unknown';
export interface Ident { type: string; category: Category; desc: string; mime?: string }

type Sig = [number, string, string, Category, string, string?];
// [offset, pattern, type, category, description, mime] — pattern: text, or “hex:…” with ?? for a wildcard byte
const SIGS: Sig[] = [
  [0, 'hex:0061736d', 'wasm', 'managed', 'WebAssembly', 'application/wasm'], [0, 'dex\n', 'dex', 'mobile', 'Dalvik DEX (Android)'], [0, 'cdex', 'cdex', 'mobile', 'Compact DEX'], [0, 'vdex', 'vdex', 'mobile', 'Android VDEX'], [0, 'oat\n', 'oat', 'mobile', 'Android OAT'], [0, 'art\n', 'art', 'mobile', 'Android ART image'],
  [0, 'hex:03000800', 'axml', 'mobile', 'Android binary XML'], [0, 'hex:02000c00', 'arsc', 'mobile', 'Android resource table (resources.arsc)'], [0, 'ANDROID!', 'bootimg', 'firmware', 'Android boot image'], [0, 'VNDRBOOT', 'vendorboot', 'firmware', 'Android vendor_boot image'], [0, 'CrAU', 'ota', 'firmware', 'Android OTA payload (payload.bin)'], [0, 'hex:3aff26ed', 'sparse', 'firmware', 'Android sparse image'], [0, 'AVB0', 'vbmeta', 'firmware', 'Android vbmeta'], [0, 'hex:d7b7ab1e', 'dtbo', 'firmware', 'Android DTBO table'], [0, 'hex:c61fbc03c103191f', 'hermes', 'mobile', 'Hermes bytecode (React Native)'], [0, 'hex:f5f5dcdc', 'flutter', 'mobile', 'Dart snapshot'], [0, 'PANDA\0\0\0', 'abc', 'mobile', 'Ark bytecode (HarmonyOS)'],
  [0, 'PK\x03\x04', 'zip', 'archive', 'ZIP archive', 'application/zip'], [0, 'PK\x05\x06', 'zip', 'archive', 'Empty ZIP archive'], [0, 'PK\x07\x08', 'zip', 'archive', 'Split ZIP archive'], [0, 'hex:1f8b', 'gzip', 'archive', 'gzip stream', 'application/gzip'], [0, 'BZh', 'bzip2', 'archive', 'bzip2 stream'], [0, 'hex:fd377a585a00', 'xz', 'archive', 'XZ stream'], [0, 'hex:28b52ffd', 'zstd', 'archive', 'Zstandard stream'], [0, 'hex:04224d18', 'lz4', 'archive', 'LZ4 frame'], [0, 'hex:02214c18', 'lz4legacy', 'archive', 'LZ4 (legacy format, Linux kernel)'], [0, 'hex:894c5a4f000d0a1a0a', 'lzop', 'archive', 'LZO (lzop)'], [0, 'hex:377abcaf271c', '7z', 'archive', '7-Zip archive'], [0, 'Rar!\x1a\x07', 'rar', 'archive', 'RAR archive'], [0, 'MSCF', 'cab', 'archive', 'Microsoft Cabinet'], [257, 'ustar', 'tar', 'archive', 'TAR archive', 'application/x-tar'], [0, '!<arch>\n', 'ar', 'archive', 'ar archive / static library'], [0, '!<thin>\n', 'ar', 'archive', 'Thin ar archive (GNU)'], [0, '!<thin>\n', 'ar', 'archive', 'Thin ar archive'], [0, '070701', 'cpio', 'archive', 'cpio archive (newc)'], [0, '070702', 'cpio', 'archive', 'cpio archive (crc)'], [0, '070707', 'cpio', 'archive', 'cpio archive (odc)'], [0, 'hex:c771', 'cpio', 'archive', 'Binary cpio archive'], [0, 'hex:edabeedb', 'rpm', 'archive', 'RPM package'], [0, 'xar!', 'xar', 'archive', 'XAR archive (macOS .pkg)'], [0, 'hex:60ea', 'arj', 'archive', 'ARJ archive'], [2, '-lh', 'lha', 'archive', 'LHA/LZH archive'], [0, 'ITSF', 'chm', 'document', 'Compiled Windows help (CHM)'], [0, 'hex:5d00008000', 'lzma', 'archive', 'LZMA stream'], [0, 'hex:5d00000004', 'lzma', 'archive', 'LZMA stream'], [0, 'LZIP', 'lzip', 'archive', 'lzip stream'], [0, 'hex:1f9d', 'compress', 'archive', 'compress stream (.Z)'], [0, 'hex:785634121000', 'lzfse', 'archive', 'LZFSE'], [0, 'bvx2', 'lzfse', 'archive', 'LZFSE (Apple)'], [0, 'pbzx', 'pbzx', 'archive', 'pbzx (Apple)'], [0, 'AA01', 'aar', 'archive', 'Apple Archive'], [0, 'YAA1', 'aar', 'archive', 'Apple Archive'], [0, 'AEA1', 'aea', 'archive', 'Apple Encrypted Archive'], [0, 'SZDD\x88\xf0\x27\x33', 'szdd', 'archive', 'Microsoft COMPRESS.EXE'], [0, 'KWAJ', 'kwaj', 'archive', 'Microsoft KWAJ'], [0, 'StuffIt', 'sit', 'archive', 'StuffIt'], [0, 'hex:0e0000001a', 'ace', 'archive', 'Archive'], [7, '**ACE**', 'ace', 'archive', 'ACE archive'], [20, 'hex:dca7c4fd', 'zoo', 'archive', 'ZOO archive'],
  [0, 'hex:d0cf11e0a1b11ae1', 'ole', 'document', 'OLE2 document (Office 97-2003, MSI, MSG)'], [0, 'hex:789f3e22', 'tnef', 'document', 'TNEF message (winmail.dat)'], [0, '%PDF-', 'pdf', 'document', 'PDF document', 'application/pdf'], [0, '{\\rtf', 'rtf', 'document', 'RTF document'], [0, 'hex:4c00000001140200', 'lnk', 'data', 'Windows shortcut (.lnk)'], [0, 'ITOLITLS', 'lit', 'document', 'Microsoft Reader'], [0, 'hex:e4525c7b8cd8a74daeb15378d02996d3', 'one', 'document', 'OneNote document (.one section)'], [0, '%!PS', 'ps', 'document', 'PostScript'], [0, 'AT&TFORM', 'djvu', 'document', 'DjVu'], [0, 'hex:3f5f0300', 'hlp', 'document', 'Windows Help (HLP)'], [60, 'BOOKMOBI', 'mobi', 'document', 'Kindle book (MOBI)'],
  [0, 'regf', 'regf', 'data', 'Windows registry hive'], [0, 'ElfFile\0', 'evtx', 'data', 'Windows event log (EVTX)'], [0, 'MAM\x04', 'prefetch', 'data', 'Compressed Windows Prefetch'], [4, 'SCCA', 'prefetch', 'data', 'Windows Prefetch'], [0, 'MDMP', 'minidump', 'debug', 'Windows minidump'], [0, 'PAGEDU64', 'dump64', 'debug', 'Windows memory dump (64-bit)'], [0, 'PAGEDUMP', 'dump32', 'debug', 'Windows memory dump (32-bit)'], [0, 'Microsoft C/C++ MSF 7.00', 'pdb', 'debug', 'PDB symbol database'], [0, 'Microsoft C/C++ program database 2.00', 'pdb2', 'debug', 'PDB 2.0'], [0, 'BSJB', 'ppdb', 'debug', '.NET portable PDB / metadata'], [0, 'hex:7573660a', 'usf', 'data', 'USF'], [0, 'FILE0', 'mft', 'data', 'NTFS master file table ($MFT)'], [0, 'RSTR', 'logfile', 'data', 'NTFS $LogFile'], [0, 'hex:efcdab89', 'esedb', 'data', 'ESE database'], [4, 'hex:efcdab89', 'esedb', 'data', 'ESE database (ntds.dit, WebCache)'],
  [0, 'SQLite format 3\0', 'sqlite', 'data', 'SQLite 3 database'], [0, 'hex:377f0682', 'sqlitewal', 'data', 'SQLite WAL journal'], [0, 'hex:377f0683', 'sqlitewal', 'data', 'SQLite WAL journal'], [0, 'bplist00', 'bplist', 'data', 'Apple binary plist'], [0, 'WARC/1.', 'warc', 'archive', 'Web archive (WARC)', 'application/warc'], [0, 'WARC/0.', 'warc', 'archive', 'Web archive (WARC)', 'application/warc'], [0, 'NIBArchive', 'nib', 'data', 'Compiled Apple NIB'], [0, 'BOMStore', 'bom', 'data', 'Apple BOM / Assets.car catalog'], [0, 'hex:0000000d0000000100', 'dsstore', 'data', '.DS_Store'], [4, 'Bud1', 'dsstore', 'data', 'macOS .DS_Store'], [0, 'kych', 'keychain', 'data', 'macOS keychain'], [0, 'hex:1a45dfa3', 'mkv', 'video', 'Matroska / WebM'], [0, 'PAR1', 'parquet', 'data', 'Apache Parquet'], [0, 'ARROW1', 'arrow', 'data', 'Apache Arrow'], [0, 'Obj\x01', 'avro', 'data', 'Apache Avro'], [0, 'hex:894844460d0a1a0a', 'hdf5', 'data', 'HDF5'], [0, 'ORC', 'orc', 'data', 'Apache ORC'], [0, 'LevelDB', 'leveldb', 'data', 'LevelDB'], [0, 'hex:d9d9f7', 'cbor', 'data', 'Tagged CBOR'],
  [0, 'hex:90abcdef000000', 'dill', 'managed', 'Dart kernel file'], [0, 'hex:a3484bbe986c4aa9994c530a86d6487d41553321', 'a3x', 'managed', 'Compiled AutoIt script (.a3x)'], [0, 'Inno Setup Setup Data (', 'innosetup', 'archive', 'Inno Setup installation data (setup-0)'], [0, 'hex:cafebabe', 'class', 'managed', 'Java class'], [0, 'hex:cafed00d', 'pack200', 'managed', 'Java Pack200'], [0, 'hex:aced0005', 'javaser', 'data', 'Serialized Java object'], [0, 'JAVA PROFILE 1.0', 'hprof', 'debug', 'Java heap dump (HPROF)'], [0, 'FOR1', 'beam', 'managed', 'Erlang/Elixir module (BEAM)'], [0, '\x1bLua', 'luac', 'managed', 'Lua bytecode'], [0, '\x1bLJ', 'luajit', 'managed', 'LuaJIT bytecode'], [0, '\x1bLuac', 'luac', 'managed', 'Lua bytecode'], [0, 'RSLua', 'luac', 'managed', 'Lua'], [0, 'BC\xc0\xde', 'llvmbc', 'managed', 'LLVM bitcode'], [0, 'hex:dec0170b', 'llvmbcw', 'managed', 'Wrapped LLVM bitcode'], [0, 'ETIR', 'mrb', 'managed', 'mruby 1.x bytecode (little-endian)'], [0, 'RITE', 'mrb', 'managed', 'mruby bytecode'], [0, 'YARB', 'yarb', 'managed', 'Ruby bytecode (YARV)'], [0, 'OPCACHE', 'opcache', 'managed', 'PHP OPcache file'], [0, 'GDSC', 'gdc', 'game', 'Compiled Godot script'], [0, 'Caml1999', 'ocaml', 'managed', 'OCaml'], [0, 'hex:03f30d0a', 'pyc', 'managed', 'Python 2.7 bytecode'],
  [0, 'hex:89504e470d0a1a0a', 'png', 'image', 'PNG image', 'image/png'], [0, 'hex:ffd8ff', 'jpeg', 'image', 'JPEG image', 'image/jpeg'], [0, 'GIF8', 'gif', 'image', 'GIF image', 'image/gif'], [0, 'BM', 'bmp', 'image', 'BMP image'], [8, 'WEBP', 'webp', 'image', 'WebP image'], [0, 'hex:49492a00', 'tiff', 'image', 'TIFF image'], [0, 'hex:4d4d002a', 'tiff', 'image', 'TIFF image'], [0, 'hex:00000100', 'ico', 'image', 'Windows icon'], [0, 'hex:00000200', 'cur', 'image', 'Windows cursor'], [0, 'icns', 'icns', 'image', 'Apple icons'], [0, '8BPS', 'psd', 'image', 'Photoshop'], [0, 'DDS ', 'dds', 'image', 'DDS texture'], [0, 'hex:ab4b5458203131bb0d0a1a0a', 'ktx', 'image', 'KTX texture'], [0, 'hex:ab4b5458203230bb0d0a1a0a', 'ktx', 'image', 'KTX2 texture'], [0, 'glTF', 'glb', 'model', 'Binary glTF model (GLB)'], [0, 'hex:13aba15c', 'astc', 'image', 'ASTC texture'], [0, 'PVR\x03', 'pvr', 'image', 'PVR texture'], [0, 'qoif', 'qoi', 'image', 'QOI image'], [40, ' EMF', 'emf', 'image', 'Windows enhanced metafile (EMF)'], [0, 'hex:d7cdc69a', 'wmf', 'image', 'Windows metafile (WMF, placeable header)'], [4, 'ftypavif', 'avif', 'image', 'AVIF image'], [4, 'ftypheic', 'heic', 'image', 'HEIC image'], [0, 'hex:0000000c6a502020', 'jp2', 'image', 'JPEG 2000'],
  [0, 'ID3', 'mp3', 'audio', 'MP3 audio'], [0, 'OggS', 'ogg', 'audio', 'Ogg'], [0, 'fLaC', 'flac', 'audio', 'FLAC audio'], [8, 'WAVE', 'wav', 'audio', 'WAV audio'], [8, 'AVI ', 'avi', 'video', 'AVI video'], [4, 'ftyp', 'mp4', 'video', 'MP4 / QuickTime'], [0, 'FLV\x01', 'flv', 'video', 'FLV video'], [0, 'FWS', 'swf', 'web', 'Flash SWF'], [0, 'CWS', 'swf', 'web', 'Compressed Flash SWF'], [0, 'ZWS', 'swf', 'web', 'Flash SWF (LZMA)'], [0, 'MThd', 'midi', 'audio', 'MIDI'], [0, '#!AMR', 'amr', 'audio', 'AMR'], [0, 'BKHD', 'bnk', 'game', 'Wwise bank'], [0, 'RIFF', 'riff', 'data', 'RIFF container'], [0, 'FSB5', 'fsb', 'game', 'FMOD bank'],
  [0, 'wOFF', 'woff', 'font', 'WOFF font'], [0, 'wOF2', 'woff2', 'font', 'WOFF2 font'], [0, 'OTTO', 'otf', 'font', 'OpenType font'], [0, 'hex:0001000000', 'ttf', 'font', 'TrueType font'], [0, 'ttcf', 'ttc', 'font', 'TrueType collection'],
  [0, 'hex:d4c3b2a1', 'pcap', 'network', 'pcap capture'], [0, 'hex:a1b2c3d4', 'pcap', 'network', 'pcap capture (big-endian)'], [0, 'hex:4d3cb2a1', 'pcap', 'network', 'pcap capture (ns)'], [0, 'hex:a1b23c4d', 'pcap', 'network', 'pcap capture (ns)'], [0, 'hex:0a0d0d0a', 'pcapng', 'network', 'pcapng capture'], [0, 'btsnoop\0', 'btsnoop', 'network', 'Bluetooth HCI log'], [0, 'snoop\0\0\0', 'snoop', 'network', 'Solaris snoop capture'], [0, 'hex:52545353', 'etl', 'network', 'Microsoft NetMon'], [0, 'GMBU', 'netmon', 'network', 'Microsoft NetMon'],
  [0, 'hex:27051956', 'uimage', 'firmware', 'U-Boot uImage'], [0, 'hex:d00dfeed', 'dtb', 'firmware', 'Device tree (DTB / FIT)'], [0, 'hsqs', 'squashfs', 'filesystem', 'SquashFS'], [0, 'sqsh', 'squashfs', 'filesystem', 'Big-endian SquashFS'], [0, 'hex:453dcd28', 'cramfs', 'filesystem', 'CramFS'], [0, 'hex:28cd3d45', 'cramfs', 'filesystem', 'Big-endian CramFS'], [0, 'hex:8519', 'jffs2', 'filesystem', 'JFFS2'], [0, 'hex:1985', 'jffs2', 'filesystem', 'Big-endian JFFS2'], [0, 'UBI#', 'ubi', 'filesystem', 'UBI image'], [0, 'hex:31181006', 'ubifs', 'filesystem', 'UBIFS'], [0, '-rom1fs-', 'romfs', 'filesystem', 'ROMFS'], [0, 'HDR0', 'trx', 'firmware', 'TRX firmware'], [0, 'hex:e9', 'esp', 'firmware', 'ESP8266/ESP32 image'], [0, 'UF2\n', 'uf2', 'firmware', 'UF2 firmware'], [0, 'DfuSe', 'dfuse', 'firmware', 'DfuSe (STM32)'], [0, 'hex:7f454c46', 'elf', 'native', 'ELF'], [0, 'hex:5aa5f00f', 'ifd', 'firmware', 'Intel Flash descriptor'], [16, 'hex:5aa5f00f', 'ifd', 'firmware', 'Intel Flash (IFD descriptor)'], [40, '_FVH', 'uefi', 'firmware', 'UEFI firmware volume'], [0, 'VZ', 'te', 'native', 'TE image (UEFI)'], [0, 'hex:bd9b7dfa', 'uefi', 'firmware', 'UEFI capsule'], [0, 'hex:b9820910', 'amicap', 'firmware', 'AMI capsule'], [0, 'IMG4', 'img4', 'firmware', 'Apple IMG4'], [0, 'hex:3031', 'x', 'unknown', '?'], [4, 'IM4P', 'im4p', 'firmware', 'Apple IM4P'], [0, '3gmI', 'img3', 'firmware', 'Apple IMG3'], [0, 'hex:27fb', 'lzmad', 'archive', 'D-Link LZMA'], [0, 'DUMA', 'duma', 'firmware', 'Firmware'], [0, 'BRCM', 'brcm', 'firmware', 'Broadcom'], [0, 'OSRM', 'osrm', 'firmware', 'Firmware'], [0, 'hex:55aa', 'optionrom', 'firmware', 'PCI option ROM'],
  [32769, 'CD001', 'iso', 'filesystem', 'ISO 9660 image'], [1080, 'hex:53ef', 'ext', 'filesystem', 'ext2/3/4 file system'], [54, 'FAT1', 'fat', 'filesystem', 'FAT12/16'], [82, 'FAT32', 'fat', 'filesystem', 'FAT32'], [3, 'NTFS    ', 'ntfs', 'filesystem', 'NTFS'], [3, 'EXFAT   ', 'exfat', 'filesystem', 'exFAT'], [1024, 'H+', 'hfsplus', 'filesystem', 'HFS+'], [1024, 'HX', 'hfsplus', 'filesystem', 'HFSX'], [32, 'NXSB', 'apfs', 'filesystem', 'APFS'], [0, 'XFSB', 'xfs', 'filesystem', 'XFS'], [65600, '_BHRfS_M', 'btrfs', 'filesystem', 'Btrfs'], [1024, 'hex:1020f5f2', 'f2fs', 'filesystem', 'F2FS'], [1024, 'hex:e2e1f5e0', 'erofs', 'filesystem', 'EROFS'], [0, 'koly', 'dmg', 'filesystem', 'Apple disk image (DMG)'], [0, 'conectix', 'vhd', 'filesystem', 'VHD disk'], [0, 'vhdxfile', 'vhdx', 'filesystem', 'VHDX disk'], [0, 'KDMV', 'vmdk', 'filesystem', 'VMDK disk'], [0, 'QFI\xfb', 'qcow2', 'filesystem', 'QCOW2 disk'], [64, 'hex:7f10dabe', 'vdi', 'filesystem', 'VirtualBox VDI disk'], [0, 'MSWIM\0\0\0', 'wim', 'filesystem', 'Windows image (WIM)'], [0, 'EVF\x09\x0d\x0a\xff\x00', 'ewf', 'filesystem', 'EnCase image (E01)'], [0, 'AFF', 'aff', 'filesystem', 'AFF forensic image'], [0, 'LUKS\xba\xbe', 'luks', 'crypto', 'LUKS volume'], [3, '-FVE-FS-', 'bitlocker', 'crypto', 'BitLocker volume'], [512, 'EFI PART', 'gpt', 'filesystem', 'GPT partition table'], [510, 'hex:55aa', 'mbr', 'filesystem', 'MBR boot sector'],
  [0, '-----BEGIN', 'pem', 'crypto', 'PEM object'], [0, 'ssh-', 'sshpub', 'crypto', 'SSH public key'], [0, 'openssh-key-v1', 'sshkey', 'crypto', 'OpenSSH key'], [0, 'PuTTY-User-Key-File', 'ppk', 'crypto', 'PuTTY key'], [0, 'Salted__', 'openssl', 'crypto', 'OpenSSL encrypted data (enc)'], [0, 'age-encryption.org/v1', 'age', 'crypto', 'age-encrypted file'], [0, 'hex:99010d04', 'pgp', 'crypto', 'PGP key'], [0, 'hex:feedfeed', 'jks', 'crypto', 'Java keystore (JKS)'], [0, 'hex:cececece', 'jceks', 'crypto', 'JCEKS keystore'], [0, 'hex:03d9a29a67fb4bb5', 'kdbx', 'crypto', 'KeePass 2 database'], [0, 'hex:03d9a29a65fb4bb5', 'kdb', 'crypto', 'KeePass 1 database'], [0, 'ANDROID BACKUP', 'ab', 'mobile', 'Android backup'],
  [0, 'GGUF', 'gguf', 'model', 'GGUF model'], [0, 'tjgg', 'ggml', 'model', 'GGML model (ggjt)'], [0, 'lmgg', 'ggml', 'model', 'GGML model'], [0, 'fmgg', 'ggml', 'model', 'GGML model (ggmf)'], [0, 'algg', 'ggml', 'model', 'GGML LoRA adapter (ggla)'], [4, 'TFL3', 'tflite', 'model', 'TensorFlow Lite model'], [0, 'CBM1', 'catboost', 'model', 'CatBoost model'], [0, 'binf', 'xgboost', 'model', 'XGBoost model (binary)'], [0, 'hex:7b4c00000000000000076c6561726e6572', 'xgboost', 'model', 'XGBoost model (UBJSON)'], [4, 'ORTM', 'ort', 'model', 'ONNX Runtime model (ORT)'], [0, 'hex:420043004e00000042', 'cntk', 'model', 'CNTK model (version 1)'], [0, 'RKNN', 'rknn', 'model', 'RKNN model (Rockchip NPU)'], [0, 'CYPTRKNN', 'rknn', 'model', 'RKNN model (Rockchip NPU), encrypted'], [0, 'VPMN', 'nbg', 'model', 'Vivante NPU network (NBG)'], [4, 'ET12', 'executorch', 'model', 'ExecuTorch program'], [0, 'hex:1201000000000000', 'mxnetpar', 'model', 'MXNet parameters'], [0, 'hex:dd857600', 'ncnn', 'model', 'ncnn network (binary)'], [0, '\x93NUMPY', 'npy', 'model', 'NumPy array'], [0, 'hex:8002', 'pickle', 'data', 'Python pickle (protocol 2)'], [0, 'hex:8003', 'pickle', 'data', 'Python pickle (protocol 3)'], [0, 'hex:8004', 'pickle', 'data', 'Python pickle (protocol 4)'], [0, 'hex:8005', 'pickle', 'data', 'Python pickle (protocol 5)'],
  [0, 'hex:0c0000004d005300420041004d004c00', 'baml', 'managed', 'WPF document (BAML, compiled XAML)'], [0, 'UnityFS', 'unityfs', 'game', 'Unity AssetBundle'], [0, 'UnityWeb', 'unityfs', 'game', 'Unity Web AssetBundle'], [0, 'UnityRaw', 'unityfs', 'game', 'Unity AssetBundle'], [0, 'hex:af1bb1fa', 'il2cpp', 'game', 'IL2CPP metadata (global-metadata.dat)'], [0, 'GDPC', 'pck', 'game', 'Godot package (PCK)'], [0, 'NES\x1a', 'ines', 'game', 'NES cartridge (iNES)'], [260, 'hex:ceed6666cc0d000b', 'gb', 'game', 'Game Boy ROM'], [4, 'hex:24ffae51', 'gba', 'game', 'Game Boy Advance ROM'], [256, 'SEGA', 'md', 'game', 'Mega Drive ROM'], [0, 'hex:80371240', 'n64', 'game', 'Nintendo 64 ROM'], [0, 'hex:37804012', 'n64', 'game', 'Nintendo 64 ROM (v64)'], [0, 'hex:40123780', 'n64', 'game', 'Nintendo 64 ROM (n64)'], [0, 'PS-X EXE', 'psx', 'game', 'PlayStation executable'], [0, '\0PSF', 'sfo', 'game', 'PARAM.SFO'], [0, 'SCE\0', 'self', 'game', 'PlayStation SELF'], [0, 'XBEH', 'xbe', 'game', 'Xbox executable'], [0, 'XEX2', 'xex', 'game', 'Xbox 360 executable'], [0, 'NRO0', 'nro', 'game', 'Nintendo Switch NRO'], [0, 'NSO0', 'nso', 'game', 'Nintendo Switch NSO'], [16, 'NRO0', 'nro', 'game', 'Nintendo Switch NRO'], [0, 'PFS0', 'pfs0', 'game', 'Nintendo Switch NSP'], [256, 'HEAD', 'xci', 'game', 'Nintendo Switch XCI'], [256, 'NCSD', 'ncsd', 'game', 'Nintendo 3DS'], [256, 'NCCH', 'ncch', 'game', 'Nintendo 3DS NCCH'], [0, 'hex:c1832a9e', 'uasset', 'game', 'Unreal Engine asset'], [0, 'VPK', 'vpk', 'game', 'Valve package'], [0, 'hex:3412aa55', 'vpk', 'game', 'Valve VPK package'], [0, 'BSA\0', 'bsa', 'game', 'Bethesda archive'], [0, 'RPGMVP', 'rpgmv', 'game', 'RPG Maker'], [0, 'RGSSAD', 'rgss', 'game', 'RPG Maker archive'], [0, 'PACK', 'pak', 'game', 'Quake package'],
  [0, 'hex:7801', 'zlib', 'archive', 'zlib stream'], [0, 'hex:789c', 'zlib', 'archive', 'zlib stream'], [0, 'hex:78da', 'zlib', 'archive', 'zlib stream'], [0, 'hex:785e', 'zlib', 'archive', 'zlib stream'], [0, 'hex:be0e31', 'wxapkg', 'mobile', 'WeChat mini program'], [0, 'V1MMWX', 'wxapkgenc', 'mobile', 'Encrypted WeChat mini program'], [0, 'hex:4b4c4d', 'klm', 'x' as any, '?'], [0, 'MAGE', 'x', 'unknown', '?'], [0, 'Cr24', 'crx', 'web', 'Chrome extension (CRX)'], [0, 'hex:04000000', 'asar?', 'unknown', '?'], [0, 'IWAD', 'wad', 'game', 'Doom WAD'], [0, 'PWAD', 'wad', 'game', 'Doom WAD'], [0, 'FORM', 'iff', 'data', 'IFF container'], [4, 'LfLe', 'evt', 'data', 'Windows event log (EVT)'], [0, 'hex:7f43454c', 'cel', 'data', 'CEL'], [0, 'DICM', 'dicom', 'data', 'DICOM'], [128, 'DICM', 'dicom', 'data', 'DICOM image'], [0, 'hex:feedface', 'macho', 'native', 'Mach-O'], [0, 'WOW64', 'x', 'unknown', '?'], [0, 'hex:ce0ea5', 'x', 'unknown', '?'], [0, 'GBL ', 'gbl', 'firmware', 'Gecko Bootloader'], [0, 'hex:eb17a603', 'gbl', 'firmware', 'Silicon Labs GBL image'], [0, 'hex:0ff0ad0b', 'x', 'unknown', '?'], [0, 'cuda', 'cubin', 'native', 'CUDA'], [0, 'hex:50ed55ba', 'fatbin', 'native', 'NVIDIA fatbin'], [0, '__CLANG_OFFLOAD_BUNDLE__', 'offload', 'native', 'Clang offload bundle'], [0, 'hex:03022307', 'spirv', 'native', 'SPIR-V'], [0, 'DXBC', 'dxbc', 'native', 'Compiled DirectX shader'], [0, 'MTLB', 'metallib', 'native', 'Metal library'], [0, 'hex:23424153', 'x', 'unknown', '?'],
];
SIGS.push([0, 'PARE', 'parquet', 'data', 'Encrypted Apache Parquet']);
SIGS.push(
  [0, 'cook\0\0', 'cookies', 'data', 'Safari cookies'], [0, 'ASL DB', 'asl', 'data', 'Apple log (ASL)'], [0, '\0mlocate', 'mlocate', 'data', 'mlocate database'], [0, 'Client UrlCache MMF', 'msiecf', 'data', 'Internet Explorer history (index.dat)'], [0, 'TZif', 'tzif', 'data', 'Time zone (TZif)'], [0, 'utmpx-1.00', 'utmp', 'data', 'macOS utmpx sessions'], [0, 'LPKSHHRH', 'journal', 'data', 'systemd journal'],
  [0, 'hex:ff060000734e61507059', 'snappy', 'archive', 'Framed Snappy stream'],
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

/** Symbol table in its place: a real COFF object, even without an extension. */
const coffSane = (b: Uint8Array) => { const d = new DataView(b.buffer, b.byteOffset, b.length), sp = d.getUint32(8, true), n = d.getUint32(12, true); return n > 0 && n < 1e6 && sp >= 20 && sp + n * 18 + 4 <= b.length && sp + n * 18 + d.getUint32(sp + n * 18, true) === b.length; };
/** First valid TAR header (checksum), even without “ustar”. */
const tarHeader = (b: Uint8Array): boolean => { if (b.length < 1024 || !b[0]) return false; let s = 0; for (let i = 0; i < 512; i++) s += i >= 148 && i < 156 ? 32 : b[i]; const t = String.fromCharCode(...b.subarray(148, 156)).replace(/\0.*/s, '').trim(); return /^[0-7]{3,7}$/.test(t) && parseInt(t, 8) === s && /^[0-7 ]{6,7}/.test(String.fromCharCode(...b.subarray(100, 107))); };
/** A pickle followed by other data (weights of old PyTorch models): its first instructions must make sense. */
const pickleStart = (b: Uint8Array): boolean => { let n = 0; try { for (const i of pickleOps(Buffer.from(b.buffer, b.byteOffset, b.length))) { if (i.op === 'STOP') return n > 1; if (++n > 500) return true; } } catch { /* not a pickle */ } return false; };
/** Python pickle of protocol 0 or 1: no signature, so its instructions must follow one another up to a STOP. */
const oldPickle = (b: Uint8Array): boolean => {
  if (b.length < 4 || b.length > 1 << 28 || !/^(?:c[\w.]+\n[\w.]+\n|\((?:i[\w.]+\n[\w.]+\n|[dlt](?:p\d+\n|q|\.)|[cSVIFL(\]})K-NU])|[\]})][qr.(]|\((?:lp|dp)\d)/.test(String.fromCharCode(...b.subarray(0, 200)))) return false;
  let n = 0;
  try { for (const i of pickleOps(Buffer.from(b.buffer, b.byteOffset, b.length))) { if (i.op === 'STOP') return n > 1; if (++n > 2000) return true; } } catch { /* not a pickle */ }
  return false;
};
/** Nature of a content; never throws, even on damaged data. */
export function identify(b: Uint8Array, name = ''): Ident { try { return identifyRaw(b, name); } catch { return { type: 'data', category: 'unknown', desc: 'Binary data (inconsistent headers)' }; } }
function identifyRaw(b: Uint8Array, name: string): Ident {
  if (isObjectArchive(b)) return { type: 'ar', category: 'native', desc: `Static library (${plural(archiveObjects(b).length, 'object')})`, mime: 'application/x-archive' };
  const ext = name.toLowerCase().match(/\.([a-z0-9]+)$/)?.[1] ?? '';
  // Formats without a signature: known by their name, then checked by their structure
  const base = name.split(/[\\/]/).pop() ?? '';
  if (/\.customdestinations-ms$/i.test(base) && b.length >= 12 && b[0] === 2 && b[1] === 0 && b[2] === 0 && b[3] === 0) return { type: 'jumplist', category: 'data', desc: 'Windows jump list (customDestinations-ms)' };
  if (/^\$I/i.test(base) && b.length >= 24 && (b[0] === 1 || b[0] === 2) && b.subarray(1, 8).every((x) => x === 0)) return { type: 'recycle', category: 'data', desc: 'Windows Recycle Bin record ($I)' };
  if (/^INFO2$/i.test(base) && b.length >= 20 && [280, 800].includes(b[12] | (b[13] << 8) | (b[14] << 16) | (b[15] << 24))) return { type: 'recycle', category: 'data', desc: 'Windows Recycle Bin index (INFO2)' };
  // File trailers: they take precedence over the start, which is only a data block
  if (b.length > 512 && Buffer.from(b.subarray(b.length - 512, b.length - 508)).toString('latin1') === 'koly') return { type: 'dmg', category: 'filesystem', desc: 'Apple disk image (DMG)' };
  if (b.length > 512 && Buffer.from(b.subarray(b.length - 512, b.length - 504)).toString('latin1') === 'conectix') return { type: 'vhd', category: 'filesystem', desc: 'VHD disk' };
  if (b.length > 1024 && b[0] === 0x45 && b[1] === 0x52 && b[512] === 0x50 && b[513] === 0x4d) return { type: 'apm', category: 'filesystem', desc: 'Apple partition map disk' };
  // OCaml bytecode in the file trailer; a native “-custom” executable stays native
  if (isOcamlExe(b) && !(b[0] === 0x4d && b[1] === 0x5a) && !(b[0] === 0x7f && b[1] === 0x45) && !/^(feedfac[ef]|c[ef]faedfe|cafebabe)$/.test(Buffer.from(b.subarray(0, 4)).toString('hex'))) return { type: 'ocaml', category: 'managed', desc: 'OCaml bytecode executable (ocamlrun)' };
  if (b.length > 4096 && b[0] === 0x73 && b[1] === 0x70 && b[2] === 0x72 && b[3] === 0x73 && b[4] === 0 && b[7] === 3) return { type: 'sparseimage', category: 'filesystem', desc: 'Apple sparse disk image' };
  { const v = vendorKind(Buffer.from(b.buffer, b.byteOffset, b.length)); if (v) return { type: v.type, category: /^(minifs|partclone|btrfsstream|uzip)$/.test(v.type) ? 'filesystem' : v.type === 'xalz' ? 'archive' : 'firmware', desc: v.desc }; }
  if (isSquash(b)) return { type: 'squashfs', category: 'filesystem', desc: 'SquashFS' };
  if (b.length > 200 && b[128] === 0x44 && b[129] === 0x49 && b[130] === 0x43 && b[131] === 0x4d) return { type: 'dicom', category: 'data', desc: 'DICOM image' };
  if (!b.length) return { type: 'empty', category: 'unknown', desc: 'Empty file' };
  // A kernel with an EFI stub is also a PE: the kernel comes first
  { const k = kernelKind(Buffer.from(b.buffer, b.byteOffset, b.length)); if (k && !k.kind.startsWith('U-Boot')) return { type: 'linux', category: 'firmware', desc: `Linux kernel${k.release ? ` ${k.release}` : ''}, ${k.kind}${/^(x86|ARM|RISC)/.test(k.kind) ? '' : `, ${k.arch}`}` }; }
  if (isPe(b)) {
    const bin = new Bin(b), pe = bin.u32(0x3c), opt = pe + 24, is64 = bin.u16(opt) === 0x20b, clr = opt + (is64 ? 112 : 96) + 14 * 8, sub = bin.u16(opt + 68), ch = bin.u16(pe + 22);
    const nd = bin.u32(opt + (is64 ? 108 : 92));
    const net = nd > 14 && bin.has(clr, 4) && bin.u32(clr) !== 0;
    return { type: net ? 'dotnet' : 'pe', category: net ? 'managed' : 'native', desc: `${net ? '.NET assembly' : ch & 0x2000 ? 'Windows library (DLL)' : sub === 1 ? 'Windows driver' : sub >= 10 && sub <= 13 ? 'EFI image' : 'Windows executable'} PE32${is64 ? '+' : ''}`, mime: 'application/vnd.microsoft.portable-executable' };
  }
  if (b.length > 16384 && b[4096] === 0x67 && b[4097] === 0x44 && b[4098] === 0x6c && b[4099] === 0x61) return { type: 'super', category: 'firmware', desc: 'Android dynamic partitions (super)' };
  if (b[0] === 0x4d && b[1] === 0x5a && b.length > 64) {
    const o = new DataView(b.buffer, b.byteOffset).getUint32(0x3c, true);
    const s = o + 2 < b.length ? String.fromCharCode(b[o], b[o + 1]) : '';
    return s === 'NE' ? { type: 'ne', category: 'native', desc: '16-bit Windows executable (NE)' } : s === 'LE' || s === 'LX' ? { type: 'le', category: 'native', desc: 'LE/LX executable (VxD, OS/2)' } : { type: 'mz', category: 'native', desc: 'DOS executable (MZ)' };
  }
  if (isElf(b)) { const bin = new Bin(b, b[5] !== 2), t = bin.u16(16), m = bin.u16(18); if (m === 190 || m === 224) return { type: 'gpuobj', category: 'native', desc: m === 190 ? 'CUDA code (cubin)' : 'AMD GPU code (HSA)', mime: 'application/x-elf' }; return { type: 'elf', category: 'native', desc: `ELF ${b[4] === 2 ? 64 : 32}-bit ${['', 'object', 'executable', 'shared/PIE', 'core dump'][t] ?? ''} (machine ${m})`, mime: 'application/x-elf' }; }
  { const z = Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 2048)).toString('latin1'); if (/^\d{2,9}:\d+:/.test(z) && /(?<!\d)\d+:(version|intercepted|client_conn|server_conn|request)[;,]/.test(z)) return { type: 'mitm', category: 'network', desc: 'mitmproxy capture' }; }
  if (isFat(b)) return { type: 'macho', category: 'native', desc: 'universal Mach-O' };
  if (isMacho(b)) return { type: 'macho', category: 'native', desc: 'Mach-O' };
  // Python
  if (b.length > 16 && b[2] === 0x0d && b[3] === 0x0a) { const v = pythonVersion(b[0] | (b[1] << 8)); if (v) return { type: 'pyc', category: 'managed', desc: `Python ${v} bytecode` }; }
  // V8 code cache: 0xC0DExxxx, then a length that, with its header, gives the size of the file
  if (b.length >= 32 && b[2] === 0xde && b[3] === 0xc0 && b[1] < 0x40) { const dv = new DataView(b.buffer, b.byteOffset), fits = [[20, 32], [16, 24], [16, 28], [20, 24], [24, 32], [24, 40], [12, 20]].some(([at, h]) => dv.getUint32(at, true) + h === b.length); if (fits || /^(jsc|cache|bin)$/.test(ext)) return { type: 'v8cache', category: 'script', desc: 'JavaScript compiled by V8 (code cache, bytenode .jsc)' }; }
  // Dart / Android specific
  if (b.length > 8 && b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78 && b[3] === 0x0a) return { type: 'dex', category: 'mobile', desc: `Dalvik DEX ${String.fromCharCode(b[4], b[5], b[6])}` };
  // ASAR: Pickle header
  if (b.length > 16 && b[0] === 4 && !b[1] && !b[2] && !b[3]) { const dv = new DataView(b.buffer, b.byteOffset); const n = dv.getUint32(12, true); if (n > 10 && n < b.length && b[16] === 0x7b) return { type: 'asar', category: 'archive', desc: 'ASAR archive (Electron)' }; }
  if (isNds(b)) return { type: 'nds', category: 'game', desc: 'Nintendo DS ROM' };
  if (isSmd(b)) return { type: 'md', category: 'game', desc: 'Mega Drive ROM (interleaved SMD dump)' };
  if (isBink(b)) return { type: 'bink', category: 'video', desc: b[0] === 0x4b ? 'Bink 2 video' : 'Bink video' };
  if (isVkCache(b)) return { type: 'vkcache', category: 'data', desc: 'Vulkan pipeline cache' };
  if (isLabview(b)) return { type: 'labview', category: 'data', desc: labviewDesc(b) };
  // safetensors
  if (b.length > 16 && b[8] === 0x7b && b[9] === 0x22) { const n = Number(new DataView(b.buffer, b.byteOffset).getBigUint64(0, true)); if (n > 2 && n < b.length) return { type: 'safetensors', category: 'model', desc: 'safetensors model' }; }
  for (const s of compiled) {
    if (s.bytes.length < 3 && s.off < 100 && !['gzip', 'zlib', 'bmp', 'esp', 'jffs2', 'optionrom', 'cpio', 'pickle', 'mbr', 'compress', 'arj', 'te'].includes(s.type)) { /* short signatures accepted below */ }
    if (s.off + s.bytes.length > b.length) continue;
    let ok = true;
    for (let i = 0; i < s.bytes.length; i++) if (b[s.off + i] !== s.bytes[i]) { ok = false; break; }
    if (!ok) continue;
    if (s.type === 'zip') return zipKind(b, name);
    if (s.type === 'ole') return oleKind(b, name);
    if (s.type === 'class') { const maj = (b[6] << 8) | b[7]; if (maj < 45) continue; return { type: 'class', category: 'managed', desc: `Java ${maj >= 49 ? maj - 44 : '1.' + (maj - 44)} class` }; }
    if (s.type === 'esp') { if (b.length < 24 || b[1] > 16 || b[2] > 3) continue; }
    if (s.type === 'mbr') { if (b.length < 512 || b.length % 512 || !(b[446] === 0x80 || b[446] === 0)) continue; }
    if (s.type === 'optionrom' && (b[2] === 0 || b[2] * 512 > b.length + 65536)) continue;
    if (s.type === 'cpio' && s.bytes.length === 2 && ext !== 'cpio') continue;
    if (s.type === 'zlib' && ((b[0] << 8) | b[1]) % 31) continue;
    if (s.type === 'bmp' && (b.length < 26 || new DataView(b.buffer, b.byteOffset).getUint32(2, true) > b.length * 2)) continue;
    // Three-letter signatures that ordinary text can contain: the structure that follows is checked
    if (s.type === 'mp3' && b[0] === 0x49 && !(b.length > 10 && b[3] >= 2 && b[3] <= 4 && b[4] < 0xff && b[6] < 0x80 && b[7] < 0x80 && b[8] < 0x80 && b[9] < 0x80)) continue;
    if (s.type === 'swf') { const len = b.length >= 8 ? new DataView(b.buffer, b.byteOffset).getUint32(4, true) : 0; if (!(b.length > 8 && b[3] >= 1 && b[3] <= 64 && len >= 21 && len <= 1 << 30 && (b[0] !== 0x43 || b[8] === 0x78) && (b[0] !== 0x5a || b.length <= 12 || b[12] === 0x5d))) continue; }
    if (s.type === 'bzip2' && !(b.length >= 10 && b[3] >= 0x31 && b[3] <= 0x39 && /^(314159265359|177245385090)$/.test(Buffer.from(b.buffer, b.byteOffset + 4, 6).toString('hex')))) continue;
    if (s.type === 'lha' && !(b.length > 21 && b[6] === 0x2d)) continue;
    if (s.type === 'orc' && !(b.length > 16 && b[b.length - 4] === 0x4f && b[b.length - 3] === 0x52 && b[b.length - 2] === 0x43)) continue;
    // EMF: first EMR_HEADER record (type 1) long enough to carry the signature
    if (s.type === 'emf' && !(b[0] === 1 && b[1] === 0 && b[2] === 0 && b[3] === 0 && new DataView(b.buffer, b.byteOffset).getUint32(4, true) >= 88)) continue;
    if (s.type === 'ico' && (b.length < 22 || b[4] === 0)) continue;
    if (s.type === 'jffs2' && !(b[2] === 1 || b[2] === 2 || b[3] === 1 || b[3] === 2 || b[2] === 3) ) continue;
    if (s.type === 'arj' && ext !== 'arj') continue;
    if (s.type === 'te' && b.length < 40) continue;
    if (s.type === 'pickle' && b[b.length - 1] !== 0x2e && !pickleStart(b)) continue;
    if (s.type === 'ttf' && ext && !/ttf|otf|tte/.test(ext) && b[4] === 0 && b[5] === 0) continue;
    if (s.type === 'axml' && b.length < 8) continue;
    if (s.type === 'gzip' && b[2] !== 8) continue;
    if (s.type === 'pyc' ) return { type: 'pyc', category: 'managed', desc: s.desc };
    if (s.type === 'uefi' && s.off === 40 && b.length < 72) continue;
    if (s.type === 'bplist' && ext === 'webarchive') return { type: 'webarchive', category: 'web', desc: 'Safari web archive' };
    if (s.type === 'gzip' && ext === 'har') return { type: 'ohpkg', category: 'mobile', desc: 'HarmonyOS library package (HAR)' };
    return { type: s.type, category: s.category, desc: s.desc, mime: s.mime };
  }
  if (isBigObj(b) || (isCoffObject(b) && (/^(obj|o|lib)$/.test(ext) || coffSane(b)))) return { type: 'coff', category: 'native', desc: 'COFF object' };
  if (isDol(b)) return { type: 'dol', category: 'native', desc: 'GameCube / Wii executable (DOL)' };
  if (b.length > 8 && b[0] === 0 && b[1] === 0 && b[2] === 3 && b[3] === 0xf3) return { type: 'hunk', category: 'native', desc: 'Amiga executable (Hunk)' };
  if (b.length > 40 && Buffer.from(b.buffer, b.byteOffset, 8).toString('latin1') === 'Joy!peff') return { type: 'pef', category: 'native', desc: 'Classic Mac OS executable (PEF)' };
  { const x = Buffer.from(b.buffer, b.byteOffset, b.length), mx = minixVersion(x); if (mx) return { type: 'minix', category: 'filesystem', desc: `Minix ${mx.v} file system` }; const uf = ufsAt(x); if (uf) return { type: 'ufs', category: 'filesystem', desc: `UFS${uf.v} file system` }; if (lvmAt(x) >= 0) return { type: 'lvm2', category: 'filesystem', desc: 'LVM2 physical volume' }; if (isYaffs(x)) return { type: 'yaffs', category: 'filesystem', desc: 'YAFFS file system' }; }
  if (b.length > 40 && b[0] === 0x14 && b[5] === 0x0b && new DataView(b.buffer, b.byteOffset).getUint32(1) < Math.min(b.length + 1, 65536) && new DataView(b.buffer, b.byteOffset).getUint32(1) > 17) return { type: 'bsm', category: 'data', desc: 'BSM audit trail' };
  if (tarHeader(b)) return { type: 'tar', category: 'archive', desc: 'TAR archive (old format)' };
  if (isArc(b)) return { type: 'arc', category: 'archive', desc: 'ARC archive' };
  { const x = Buffer.from(b.buffer, b.byteOffset, b.length), m = protoKind(x) ?? binaryModelKind(x, ext); if (m) return { ...m, category: 'model' }; }
  if (oldPickle(b)) return { type: 'pickle', category: 'data', desc: 'Python pickle (protocol 0 or 1)' };
  if (b.length < 1 << 25) { const c = cortexM(b); if (c) return { type: 'cortexm', category: 'firmware', desc: `Cortex-M firmware (base 0x${c.base.toString(16)})` }; }
  return textKind(b, ext);
}

function zipKind(b: Uint8Array, name: string): Ident {
  const s = Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 1 << 20)).toString('latin1');
  const tail = Buffer.from(b.buffer, b.byteOffset + Math.max(0, b.length - (4 << 20)), Math.min(b.length, 4 << 20)).toString('latin1');
  const has = (n: string) => tail.includes(n) || s.includes(n);
  if (has('AndroidManifest.xml') && (has('classes.dex') || has('resources.arsc'))) return { type: 'apk', category: 'mobile', desc: has('BundleConfig.pb') ? 'Android App Bundle (AAB)' : 'Android application (APK)', mime: 'application/vnd.android.package-archive' };
  if (has('base/manifest/AndroidManifest.xml')) return { type: 'aab', category: 'mobile', desc: 'Android App Bundle (AAB)' };
  if (has('toc.pb') && has('.apk')) return { type: 'apks', category: 'mobile', desc: 'APK set (APKS)' };
  if (has('manifest.json') && has('.apk') && /\.(xapk|apkm)$/i.test(name)) return { type: 'apks', category: 'mobile', desc: 'XAPK / APKM' };
  if (/Payload\/[^/]+\.app\//.test(s) || /Payload\/[^/]+\.app\//.test(tail)) return { type: 'ipa', category: 'mobile', desc: 'iOS application (IPA)' };
  if (has('module.json') && has('ets/modules.abc') || /\.(hap|hsp|app)$/i.test(name) && has('pack.info')) return { type: 'hap', category: 'mobile', desc: 'HarmonyOS application (HAP)' };
  if (has('[Content_Types].xml')) { if (has('word/')) return { type: 'docx', category: 'document', desc: 'Word document (OOXML)' }; if (has('xl/')) return { type: 'xlsx', category: 'document', desc: 'Excel workbook (OOXML)' }; if (has('ppt/')) return { type: 'pptx', category: 'document', desc: 'PowerPoint presentation (OOXML)' }; if (has('.nuspec')) return { type: 'nupkg', category: 'managed', desc: 'NuGet package' }; if (has('AppxManifest.xml')) return { type: 'appx', category: 'archive', desc: 'Windows package (APPX/MSIX)' }; if (has('extension.vsixmanifest')) return { type: 'vsix', category: 'archive', desc: 'VS Code extension (VSIX)' }; return { type: 'ooxml', category: 'document', desc: 'OPC container' }; }
  if (has('META-INF/MANIFEST.MF') && (has('.class') || /\.(jar|war|ear)$/i.test(name))) return { type: has('WEB-INF/') ? 'war' : 'jar', category: 'managed', desc: has('WEB-INF/') ? 'Java web application (WAR)' : 'Java archive (JAR)', mime: 'application/java-archive' };
  if (has('.dist-info/') || has('.egg-info/') || /\.whl$/i.test(name)) return { type: 'whl', category: 'managed', desc: 'Python package (wheel)' };
  if (has('mimetypeapplication/epub')) return { type: 'epub', category: 'document', desc: 'EPUB book' };
  if (has('mimetypeapplication/vnd.oasis')) return { type: 'odf', category: 'document', desc: 'OpenDocument document' };
  if (has('manifest.json') && /\.(xpi|crx)$/i.test(name)) return { type: 'xpi', category: 'web', desc: 'Browser extension' };
  if (has('com.apple.CoreML/') && has('.mlmodel')) return { type: 'mlpackage', category: 'model', desc: 'Core ML package (mlpackage)' };
  if (/\.keras$/i.test(name) || (has('config.json') && has('metadata.json') && has('.weights.h5'))) return { type: 'keras', category: 'model', desc: 'Keras 3 model' };
  if (has('MAR-INF/MANIFEST.json')) return { type: 'mar', category: 'model', desc: 'Model archive (TorchServe, MXNet Model Server)' };
  if (has('archive/data.pkl') || has('/data.pkl') || (has('data.pkl') && has('constants.pkl'))) return { type: 'pt', category: 'model', desc: 'PyTorch model' };
  if (has('trace.trace') || has('test.trace')) return { type: 'pwtrace', category: 'web', desc: 'Playwright trace' };
  if (has('metadata') && has('logic-1') && /\.sr$/i.test(name) || (has('metadata') && has('logic-1-1'))) return { type: 'sigrok', category: 'data', desc: 'Logic analyzer capture (sigrok)' };
  if (/\.saz$/i.test(name) || has('raw/1_c.txt')) return { type: 'saz', category: 'network', desc: 'Fiddler capture (SAZ)' };
  if (has('TrainingInfo') && has('Model.key')) return { type: 'mlnet', category: 'model', desc: 'ML.NET model' };
  if (has('configuration.json') && has('coefficients.bin')) return { type: 'dl4j', category: 'model', desc: 'Deeplearning4j model' };
  if (has('serialized_exported_program.json') || has('models/model.json') && has('archive_format')) return { type: 'pt', category: 'model', desc: 'PyTorch exported program (.pt2)' };
  // Central directory: an archive that holds nothing but .npy arrays
  const names = [...tail.matchAll(/PK\x01\x02[\s\S]{24}([\s\S]{2})[\s\S]{16}/g)].slice(0, 500).map((m) => tail.substr(m.index + 46, m[1].charCodeAt(0) | (m[1].charCodeAt(1) << 8)));
  if (/\.npz$/i.test(name) || (names.length > 0 && names.every((n) => /\.npy$/.test(n)))) return { type: 'npz', category: 'model', desc: 'NumPy archive' };
  return { type: 'zip', category: 'archive', desc: 'ZIP archive', mime: 'application/zip' };
}
function oleKind(b: Uint8Array, name: string): Ident {
  const s = Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 4 << 20));
  const w = (t: string) => s.includes(Buffer.from(t, 'utf16le'));
  if (/\.ms[ip]$/i.test(name) || w('䡀')) return { type: 'msi', category: 'archive', desc: 'Windows Installer (MSI)' };
  // Before the documents: the shortcuts of a jump list can name a “Workbook” or a “WordDocument”
  if (/\.automaticdestinations-ms$/i.test(name) || w('DestList')) return { type: 'jumplist', category: 'data', desc: 'Windows jump list (automaticDestinations-ms)' };
  if (w('__properties_version1.0')) return { type: 'msg', category: 'document', desc: 'Outlook message (MSG)' };
  if (w('WordDocument')) return { type: 'doc', category: 'document', desc: 'Word 97-2003 document' };
  if (w('Workbook') || w('Book')) return { type: 'xls', category: 'document', desc: 'Excel 97-2003 workbook' };
  if (w('PowerPoint Document')) return { type: 'ppt', category: 'document', desc: 'PowerPoint 97-2003' };
  if (w('EncryptedPackage')) return { type: 'ooxmlenc', category: 'document', desc: 'Encrypted Office document' };
  return { type: 'ole', category: 'document', desc: 'OLE2 compound document' };
}
function textKind(b: Uint8Array, ext: string): Ident {
  const n = Math.min(b.length, 8192);
  if (b[0] === 0xff && b[1] === 0xfe) return { type: 'utf16', category: 'text', desc: 'UTF-16 LE text' };
  if (b[0] === 0xfe && b[1] === 0xff) return { type: 'utf16', category: 'text', desc: 'UTF-16 BE text' };
  let ctl = 0;
  for (let i = 0; i < n; i++) { const c = b[i]; if (c === 0 || (c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12 && c !== 27)) ctl++; }
  if (ctl > n * 0.01) return { type: 'data', category: 'unknown', desc: 'Binary data' };
  const s = Buffer.from(b.buffer, b.byteOffset, n).toString('utf8').replace(/^\ufeff/, ''), t = s.trimStart();
  const T = (type: string, desc: string, category: Category = 'script'): Ident => ({ type, category, desc });
  { const m = textModelKind(s, ext); if (m) return T(m.type, m.desc, 'model'); }
  if (/^\d{2,9}:/.test(t) && /(?<!\d)\d+:(version|intercepted|client_conn|server_conn|request)[;,]/.test(s)) return T('mitm', 'mitmproxy capture', 'network');
  if (/"qlog_(version|format)"\s*:/.test(s.slice(0, 4000))) return T('qlog', 'QUIC / HTTP3 trace (qlog)', 'network');
  if (/^:[0-9A-Fa-f]{8,}\r?$/m.test(t.slice(0, 80)) && /^:/.test(t)) return T('ihex', 'Intel HEX', 'firmware');
  if (/^S0[0-9A-Fa-f]{6,}/.test(t)) return T('srec', 'Motorola S-record', 'firmware');
  if (isMhtml(s, ext)) return T('mhtml', 'Saved web page (MHTML)', 'web');
  if (/^\$(date|version|timescale|comment|scope)\b[\s\S]{0,6000}\$end/.test(t)) return T('vcd', 'Signal capture (VCD)', 'data');
  if (/^\s*(\/\/[^\n]*\n\s*)*\.version\s+\d+\.\d+[\s\S]{0,400}\.target\s+sm_/.test(t)) return T('ptx', 'CUDA PTX code', 'native');
  if (/^#!.*\b(python)/.test(t) || ext === 'py') return T('python', 'Python script');
  if (/^#!.*\b(node|deno|bun)/.test(t)) return T('js', 'JavaScript', 'web');
  if (/^#!.*sh\b/.test(t) || /^(sh|bash|zsh)$/.test(ext)) return T('shell', 'Shell script');
  if (/^#!/.test(t)) return T('script', 'Script');
  if (/^<\?php/.test(t)) return T('php', 'PHP script', 'web');
  if (/^<!doctype html|^<html/i.test(t)) return T('html', 'HTML page', 'web');
  if (/^<\?xml[\s\S]{0,400}<plist|^<!DOCTYPE plist|^<plist/.test(t)) return ext === 'webarchive' || /<key>WebMainResource<\/key>/.test(t) ? T('webarchive', 'Safari web archive', 'web') : T('plist', 'Apple XML plist', 'data');
  if (/^<\?xml[\s\S]{0,400}<svg|^<svg/.test(t)) return T('svg', 'SVG image', 'image');
  if (/^<\?xml[\s\S]{0,4000}<items\s+burpVersion=/.test(t)) return T('burp', 'HTTP exchanges exported by Burp Suite', 'network');
  if (/^</.test(t) && /^<\?xml|^<[a-zA-Z][\w:-]*[\s>]/.test(t)) return T('xml', 'XML document', 'data');
  if (/^(node=\S+ )?type=[A-Z_0-9]+(\[\d+\])? msg=audit\(\d+\.\d+:\d+\):/.test(t)) return T('auditd', 'Linux audit log (auditd)', 'data');
  if (/^[[{]/.test(t)) {
    if (isK8sAudit(s)) return T('k8saudit', 'Kubernetes audit log', 'data');
    if (/"log"\s*:\s*\{[\s\S]{0,200}"entries"|"log"\s*:\s*\{[\s\S]{0,120}"version"/.test(t) || ext === 'har') return T('har', 'HAR capture', 'network');
    if (/"(openapi|swagger)"\s*:/.test(t)) return T('openapi', 'OpenAPI specification', 'web');
    if (/"bug_type"\s*:/.test(t)) return T('ips', 'Apple crash report (.ips)', 'debug');
    if (/"version"\s*:\s*3[\s\S]{0,4000}"mappings"|"mappings"\s*:/.test(t) && ext === 'map') return T('sourcemap', 'Source map', 'web');
    if (/"__schema"\s*:/.test(t)) return T('graphql', 'GraphQL schema (introspection)', 'web');
    return T('json', 'JSON', 'data');
  }
  if (/^Incident Identifier:|^Process:\s+\S+ \[\d+\]/m.test(t)) return T('crash', 'Crash report', 'debug');
  if (/^(?:[0-9a-f]{8}(?:[0-9a-f]{8})? [A-Za-z?] \S+(?:\t\[\w+\])?\r?\n){3}/.test(t)) return T('text', 'List of symbols (System.map, kallsyms, nm)', 'debug');
  if (/^(WEBVTT|#EXTM3U)/.test(t)) return T('playlist', 'Playlist', 'data');
  if (/^Windows Registry Editor|^REGEDIT4/.test(t)) return T('reg', 'Windows registry export', 'data');
  if (/^From \S+@?\S* .*\d{4}\r?\n/.test(t)) return T('mbox', 'Mailbox (mbox)', 'document');
  if (/^From: |^Received: |^Return-Path: |^MIME-Version:/m.test(t.slice(0, 600)) || ext === 'eml') return T('eml', 'E-mail message', 'document');
  if (/^(openapi|swagger):/m.test(t)) return T('openapi', 'OpenAPI specification (YAML)', 'web');
  if (/^\s*(type|schema|interface|enum|input|union|scalar|directive)\s+\w+[\s\S]*\{/.test(t) && (ext === 'graphql' || ext === 'gql')) return T('graphql', 'GraphQL schema', 'web');
  const E: Record<string, [string, string, Category]> = { js: ['js', 'JavaScript', 'web'], mjs: ['js', 'JavaScript', 'web'], cjs: ['js', 'JavaScript', 'web'], ts: ['ts', 'TypeScript', 'web'], css: ['css', 'CSS', 'web'], ps1: ['powershell', 'PowerShell script', 'script'], psm1: ['powershell', 'PowerShell module', 'script'], bat: ['batch', 'Batch script', 'script'], cmd: ['batch', 'Batch script', 'script'], vbs: ['vbs', 'VBScript', 'script'], vba: ['vba', 'VBA macro', 'script'], lua: ['lua', 'Lua script', 'script'], rb: ['ruby', 'Ruby script', 'script'], pl: ['perl', 'Perl script', 'script'], smali: ['smali', 'Smali', 'mobile'], java: ['java', 'Java source', 'script'], kt: ['kotlin', 'Kotlin source', 'script'], c: ['c', 'C source', 'script'], h: ['c', 'C header', 'script'], cpp: ['cpp', 'C++ source', 'script'], rs: ['rust', 'Rust source', 'script'], go: ['go', 'Go source', 'script'], cs: ['csharp', 'C# source', 'script'], sol: ['solidity', 'Solidity source', 'script'], yar: ['yara', 'YARA rules', 'data'], yara: ['yara', 'YARA rules', 'data'], ini: ['ini', 'Configuration', 'data'], toml: ['toml', 'TOML', 'data'], yml: ['yaml', 'YAML', 'data'], yaml: ['yaml', 'YAML', 'data'], csv: ['csv', 'CSV', 'data'], map: ['sourcemap', 'Source map', 'web'], wat: ['wat', 'WebAssembly text', 'managed'], il: ['il', 'CIL', 'managed'], asm: ['asm', 'Assembly', 'script'], s: ['asm', 'Assembly', 'script'], ptx: ['ptx', 'NVIDIA PTX assembly', 'native'] };
  if (E[ext]) return { type: E[ext][0], category: E[ext][2], desc: E[ext][1] };
  if (/^(0x)?[0-9a-fA-F]{40,}\s*$/.test(t) && /^(0x)?(60|5f|36|33|34|3d|73|7f)/.test(t)) return T('evm', 'EVM bytecode (hexadecimal)', 'managed');
  if (/\b(function|const|let|var|import|export|=>)\b/.test(t) && /[{};]/.test(t) && /(function\s*\(|=>|require\(|webpack|module\.exports|document\.|window\.)/.test(t)) return T('js', 'JavaScript', 'web');
  return { type: 'text', category: 'text', desc: 'Text' };
}
