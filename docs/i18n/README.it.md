<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <b>Italiano</b> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**La piattaforma aperta di reverse engineering pensata per le persone e per gli agenti di IA.**

Decompila, esplora e spiega qualsiasi binario — codice nativo, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware e oltre 300 formati di file — con un solo motore, disponibile come server MCP, riga di comando e interfaccia web. Tutto gira in locale.

Creato e mantenuto da [isneoz1](https://github.com/isneoz1) · libero e open source (MIT) · versione 2.5.0 · 135 strumenti

> Questa pagina è una traduzione realizzata con l'aiuto dell'IA: il README in inglese fa fede e le correzioni sono benvenute. L'interfaccia e l'output degli strumenti di Revelix sono in francese.

## Avvio rapido

Richiede Node.js 22.18 o successivo (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # verifica tutti i motori
node bin/revelix.mjs app.exe         # apre qualsiasi file: identità, protezioni, passi successivi
node bin/revelix.mjs ui              # interfaccia web locale
```

<div>

Comando globale: `npm install -g github:isneoz1/revelix`

## Usalo con la tua IA (MCP)

</div>

```sh
revelix setup                    # mostra la configurazione per ogni client rilevato
revelix setup claude --write     # la scrive (viene conservata una copia di sicurezza)
```

<div>

Funziona con Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline e LM Studio. Poi chiedi con parole tue, per esempio: «Apri questo APK e spiega cosa fanno i suoi metodi nativi».

## Cosa fa

- **Codice nativo**: PE, ELF, Mach-O e 180 varianti di processore; pseudo-C dal decompilatore di Ghidra compilato in WebAssembly, emulazione, Z3, patch.
- **Codice gestito e bytecode**: Rust, .NET (decompilatore C#), Java e Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Applicazioni impacchettate**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (decompilato), AutoHotkey, PS2EXE; installer Inno Setup e WiX Burn.
- **Firmware e file system**: UEFI e Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, immagini Android — estratti in modo ricorsivo.
- **Caccia alle minacce**: YARA-X, indicatori di compromissione (STIX 2.1, MISP, Suricata), capacità collegate a MITRE ATT&CK e `explain` in parole semplici.
- **Fiducia e catena di fornitura**: firme Authenticode, Apple, APK e JAR verificate offline; SBOM (CycloneDX, SPDX) con OSV, CISA KEV ed EPSS.
- **Analisi forense e dati**: EVTX, registro, log di audit, SQLite, Parquet, pcap con impronte TLS JA3 e JA4.
- **Interoperabilità**: importa PDB e DWARF; esporta verso IDA, Ghidra, Binary Ninja, rizin e x64dbg.

## Limiti onesti

Un decompilatore non può restituire il sorgente originale: nomi e commenti cancellati dal compilatore restano persi. Tutti i limiti noti sono elencati nel README in inglese.

## Per saperne di più

- [README in inglese (riferimento)](../../README.md) · [README in francese](../../README.fr.md)
- [Sito web e video dimostrativo](https://isneoz1.github.io/revelix/)
- [Tutti gli strumenti](../REFERENCE.md) · [MCP](../MCP.md) · [Contribuire](../../CONTRIBUTING.md)

Se Revelix ti fa risparmiare tempo, una ⭐ su GitHub aiuta altri a trovarlo.

</div>
