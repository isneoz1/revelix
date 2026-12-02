<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <b>Deutsch</b> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**Die offene Reverse-Engineering-Plattform für Menschen und KI-Agenten.**

Dekompilieren, untersuchen und erklären Sie jede Binärdatei — nativer Code, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, Firmware und über 300 Dateiformate — mit einer einzigen Engine, bereitgestellt als MCP-Server, Kommandozeile und Weboberfläche. Alles läuft lokal.

Erstellt und gepflegt von [isneoz1](https://github.com/isneoz1) · frei und quelloffen (MIT) · Version 2.5.0 · 135 Werkzeuge

> Diese Seite ist eine mit KI-Unterstützung erstellte Übersetzung: Maßgeblich ist die englische README, Korrekturen sind willkommen. Oberfläche und Werkzeugausgaben von Revelix sind auf Französisch.

## Schnellstart

Benötigt Node.js 22.18 oder neuer (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # prüft alle Engines
node bin/revelix.mjs app.exe         # öffnet jede Datei: Identität, Schutzmaßnahmen, nächste Schritte
node bin/revelix.mjs ui              # lokale Weboberfläche
```

<div>

Globaler Befehl: `npm install -g github:isneoz1/revelix`

## Mit Ihrer KI verwenden (MCP)

</div>

```sh
revelix setup                    # zeigt die Konfiguration für jeden erkannten Client
revelix setup claude --write     # schreibt sie (eine Sicherung wird behalten)
```

<div>

Funktioniert mit Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline und LM Studio. Fragen Sie dann in eigenen Worten, zum Beispiel: „Öffne diese APK und erkläre, was ihre nativen Methoden tun.“

## Was es kann

- **Nativer Code**: PE, ELF, Mach-O und 180 Prozessorvarianten; Pseudo-C aus dem nach WebAssembly kompilierten Ghidra-Decompiler, Emulation, Z3, Patchen.
- **Verwalteter Code und Bytecode**: Rust, .NET (C#-Decompiler), Java und Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Gepackte Anwendungen**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (dekompiliert), AutoHotkey, PS2EXE; Installer von Inno Setup und WiX Burn.
- **Firmware und Dateisysteme**: UEFI und Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, Android-Images — rekursiv extrahiert.
- **Bedrohungssuche**: YARA-X, Kompromittierungsindikatoren (STIX 2.1, MISP, Suricata), Fähigkeiten nach MITRE ATT&CK und `explain` in einfachen Worten.
- **Vertrauen und Lieferkette**: Authenticode-, Apple-, APK- und JAR-Signaturen offline geprüft; SBOM (CycloneDX, SPDX) mit OSV, CISA KEV und EPSS.
- **Forensik und Daten**: EVTX, Registry, Audit-Logs, SQLite, Parquet, pcap mit TLS-Fingerabdrücken JA3 und JA4.
- **Interoperabilität**: importiert PDB und DWARF; exportiert nach IDA, Ghidra, Binary Ninja, rizin und x64dbg.

## Ehrliche Grenzen

Ein Decompiler kann den ursprünglichen Quellcode nicht zurückgeben: vom Compiler entfernte Namen und Kommentare bleiben verloren. Alle bekannten Grenzen stehen in der englischen README.

## Mehr erfahren

- [Englische README (maßgeblich)](../../README.md) · [Französische README](../../README.fr.md)
- [Website und Demo-Video](https://isneoz1.github.io/revelix/)
- [Alle Werkzeuge](../REFERENCE.md) · [MCP](../MCP.md) · [Mitwirken](../../CONTRIBUTING.md)

Wenn Revelix Ihnen Zeit spart, hilft ein ⭐ auf GitHub anderen, es zu finden.

</div>
