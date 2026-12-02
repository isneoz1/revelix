<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <b>Türkçe</b> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**İnsanlar ve yapay zekâ ajanları için geliştirilmiş açık tersine mühendislik platformu.**

Her türlü ikili dosyayı derlemeden geri çevirin, inceleyin ve açıklayın — yerel kod, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, ürün yazılımı ve 300'den fazla dosya biçimi — tek bir motorla; MCP sunucusu, komut satırı ve web arayüzü olarak sunulur. Her şey yerelde çalışır.

[isneoz1](https://github.com/isneoz1) tarafından oluşturuldu ve sürdürülüyor · özgür ve açık kaynak (MIT) · sürüm 2.5.0 · 135 araç

> Bu sayfa yapay zekâ yardımıyla yapılmış bir çeviridir: esas alınan metin İngilizce README'dir, düzeltmeler memnuniyetle karşılanır. Revelix'in arayüzü ve araç çıktıları Fransızcadır.

## Hızlı başlangıç

Node.js 22.18 veya daha yenisi gerekir (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # tüm motorları denetler
node bin/revelix.mjs app.exe         # herhangi bir dosyayı açar: kimlik, korumalar, sonraki adımlar
node bin/revelix.mjs ui              # yerel web arayüzü
```

<div>

Genel komut: `npm install -g github:isneoz1/revelix`

## Yapay zekânızla kullanın (MCP)

</div>

```sh
revelix setup                    # algılanan her istemci için yapılandırmayı gösterir
revelix setup claude --write     # yapılandırmayı yazar (bir yedek tutulur)
```

<div>

Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline ve LM Studio ile çalışır. Ardından kendi sözlerinizle sorun, örneğin: “Bu APK'yi aç ve yerel yöntemlerinin ne yaptığını açıkla.”

## Neler yapar

- **Yerel kod**: PE, ELF, Mach-O ve 180 işlemci çeşidi; WebAssembly'ye derlenmiş Ghidra derleyicisinden sözde C, öykünme, Z3, yama.
- **Yönetilen kod ve bayt kodu**: Rust, .NET (C# geri derleyici), Java ve Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Paketlenmiş uygulamalar**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (geri derlenmiş), AutoHotkey, PS2EXE; Inno Setup ve WiX Burn yükleyicileri.
- **Ürün yazılımı ve dosya sistemleri**: UEFI ve Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, Android imajları — özyinelemeli olarak çıkarılır.
- **Tehdit avcılığı**: YARA-X, tehlike göstergeleri (STIX 2.1, MISP, Suricata), MITRE ATT&CK ile eşlenen yetenekler ve sade bir dille `explain`.
- **Güven ve tedarik zinciri**: Authenticode, Apple, APK ve JAR imzaları çevrimdışı doğrulanır; OSV, CISA KEV ve EPSS ile SBOM (CycloneDX, SPDX).
- **Adli bilişim ve veri**: EVTX, kayıt defteri, denetim günlükleri, SQLite, Parquet, JA3 ve JA4 TLS parmak izleriyle pcap.
- **Birlikte çalışabilirlik**: PDB ve DWARF içe aktarır; IDA, Ghidra, Binary Ninja, rizin ve x64dbg'ye dışa aktarır.

## Dürüst sınırlar

Bir geri derleyici özgün kaynak kodunu geri veremez: derleyicinin sildiği adlar ve yorumlar kayıptır. Bilinen tüm sınırlar İngilizce README'de listelenmiştir.

## Daha fazla bilgi

- [İngilizce README (esas)](../../README.md) · [Fransızca README](../../README.fr.md)
- [Web sitesi ve tanıtım videosu](https://isneoz1.github.io/revelix/)
- [Tüm araçlar](../REFERENCE.md) · [MCP](../MCP.md) · [Katkıda bulunun](../../CONTRIBUTING.md)

Revelix size zaman kazandırıyorsa, GitHub'da bir ⭐ başkalarının da bulmasına yardımcı olur.

</div>
