<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <b>Bahasa Indonesia</b> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**Platform rekayasa balik terbuka yang dibuat untuk manusia dan agen AI.**

Dekompilasi, jelajahi, dan jelaskan biner apa pun — kode native, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware, dan lebih dari 300 format berkas — dengan satu mesin, tersedia sebagai server MCP, baris perintah, dan antarmuka web. Semuanya berjalan secara lokal.

Dibuat dan dikelola oleh [isneoz1](https://github.com/isneoz1) · gratis dan sumber terbuka (MIT) · versi 2.5.0 · 136 alat

> Halaman ini adalah terjemahan yang dibuat dengan bantuan AI: README berbahasa Inggris adalah acuannya dan koreksi sangat diterima. Antarmuka dan keluaran alat Revelix berbahasa Prancis.

## Mulai cepat

Memerlukan Node.js 22.18 atau lebih baru (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # memeriksa semua mesin
node bin/revelix.mjs app.exe         # membuka berkas apa pun: identitas, proteksi, langkah berikutnya
node bin/revelix.mjs ui              # antarmuka web lokal
```

<div>

Perintah global: `npm install -g github:isneoz1/revelix`

## Gunakan bersama AI Anda (MCP)

</div>

```sh
revelix setup                    # menampilkan konfigurasi untuk setiap klien yang terdeteksi
revelix setup claude --write     # menuliskannya (cadangan tetap disimpan)
```

<div>

Bekerja dengan Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline, dan LM Studio. Lalu tanyakan dengan kata-kata Anda sendiri, misalnya: “Buka APK ini dan jelaskan apa yang dilakukan metode native-nya.”

## Apa yang dilakukannya

- **Kode native**: PE, ELF, Mach-O, dan 180 varian prosesor; pseudo-C dari dekompilator Ghidra yang dikompilasi ke WebAssembly, emulasi, Z3, patching.
- **Kode terkelola dan bytecode**: Rust, .NET (dekompilator C#), Java dan Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Aplikasi terkemas**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (didekompilasi), AutoHotkey, PS2EXE; penginstal Inno Setup dan WiX Burn.
- **Firmware dan sistem berkas**: UEFI dan Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, image Android — diekstrak secara rekursif.
- **Perburuan ancaman**: YARA-X, indikator kompromi (STIX 2.1, MISP, Suricata), kemampuan yang dipetakan ke MITRE ATT&CK, dan `explain` dengan bahasa sederhana.
- **Kepercayaan dan rantai pasok**: tanda tangan Authenticode, Apple, APK, dan JAR diverifikasi secara luring; SBOM (CycloneDX, SPDX) dengan OSV, CISA KEV, dan EPSS.
- **Forensik dan data**: EVTX, registri, log audit, SQLite, Parquet, pcap dengan sidik jari TLS JA3 dan JA4.
- **Interoperabilitas**: mengimpor PDB dan DWARF; mengekspor ke IDA, Ghidra, Binary Ninja, rizin, dan x64dbg.

## Batasan yang jujur

Dekompilator tidak dapat mengembalikan kode sumber asli: nama dan komentar yang dihapus oleh kompilator tetap hilang. Semua batasan yang diketahui tercantum di README berbahasa Inggris.

## Pelajari lebih lanjut

- [README bahasa Inggris (acuan)](../../README.md) · [README bahasa Prancis](../../README.fr.md)
- [Situs web dan video demo](https://isneoz1.github.io/revelix/)
- [Semua alat](../REFERENCE.md) · [MCP](../MCP.md) · [Berkontribusi](../../CONTRIBUTING.md)

Jika Revelix menghemat waktu Anda, sebuah ⭐ di GitHub membantu orang lain menemukannya.

</div>
