<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <b>Nederlands</b> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**Het open reverse-engineeringplatform voor mensen en AI-agenten.**

Decompileer, verken en verklaar elk binair bestand — native code, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware en meer dan 300 bestandsformaten — met één engine, beschikbaar als MCP-server, opdrachtregel en webinterface. Alles draait lokaal.

Gemaakt en onderhouden door [isneoz1](https://github.com/isneoz1) · vrij en open source (MIT) · versie 2.5.0 · 135 tools

> Deze pagina is een vertaling gemaakt met hulp van AI: de Engelse README is leidend en correcties zijn welkom. De interface en de uitvoer van de tools van Revelix zijn in het Frans.

## Snel aan de slag

Vereist Node.js 22.18 of nieuwer (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # controleert alle engines
node bin/revelix.mjs app.exe         # opent elk bestand: identiteit, beveiligingen, volgende stappen
node bin/revelix.mjs ui              # lokale webinterface
```

<div>

Globaal commando: `npm install -g github:isneoz1/revelix`

## Gebruik het met je AI (MCP)

</div>

```sh
revelix setup                    # toont de configuratie voor elke gevonden client
revelix setup claude --write     # schrijft die weg (er blijft een reservekopie)
```

<div>

Werkt met Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline en LM Studio. Vraag het daarna in je eigen woorden, bijvoorbeeld: ‘Open deze APK en leg uit wat de native methoden doen.’

## Wat het doet

- **Native code**: PE, ELF, Mach-O en 180 processorvarianten; pseudo-C uit de naar WebAssembly gecompileerde Ghidra-decompiler, emulatie, Z3, patchen.
- **Beheerde code en bytecode**: Rust, .NET (C#-decompiler), Java en Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Ingepakte toepassingen**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (gedecompileerd), AutoHotkey, PS2EXE; installatieprogramma's van Inno Setup en WiX Burn.
- **Firmware en bestandssystemen**: UEFI en Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, Android-images — recursief uitgepakt.
- **Dreigingsjacht**: YARA-X, indicatoren van compromittering (STIX 2.1, MISP, Suricata), capaciteiten gekoppeld aan MITRE ATT&CK en `explain` in gewone taal.
- **Vertrouwen en toeleveringsketen**: Authenticode-, Apple-, APK- en JAR-handtekeningen offline gecontroleerd; SBOM (CycloneDX, SPDX) met OSV, CISA KEV en EPSS.
- **Forensisch onderzoek en data**: EVTX, register, auditlogs, SQLite, Parquet, pcap met TLS-vingerafdrukken JA3 en JA4.
- **Interoperabiliteit**: importeert PDB en DWARF; exporteert naar IDA, Ghidra, Binary Ninja, rizin en x64dbg.

## Eerlijke grenzen

Een decompiler kan de oorspronkelijke broncode niet teruggeven: door de compiler gewiste namen en commentaar blijven verloren. Alle bekende grenzen staan in de Engelse README.

## Meer weten

- [Engelse README (leidend)](../../README.md) · [Franse README](../../README.fr.md)
- [Website en demovideo](https://isneoz1.github.io/revelix/)
- [Alle tools](../REFERENCE.md) · [MCP](../MCP.md) · [Bijdragen](../../CONTRIBUTING.md)

Bespaart Revelix je tijd? Een ⭐ op GitHub helpt anderen het te vinden.

</div>
