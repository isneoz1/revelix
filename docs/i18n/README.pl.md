<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <b>Polski</b> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**Otwarta platforma inżynierii wstecznej stworzona dla ludzi i agentów AI.**

Dekompiluj, badaj i wyjaśniaj dowolne pliki binarne — kod natywny, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware i ponad 300 formatów plików — jednym silnikiem, dostępnym jako serwer MCP, wiersz poleceń i interfejs WWW. Wszystko działa lokalnie.

Stworzone i utrzymywane przez [isneoz1](https://github.com/isneoz1) · wolne i otwarte oprogramowanie (MIT) · wersja 2.5.0 · 136 narzędzi

> Ta strona to tłumaczenie wykonane z pomocą AI: wiążący jest README w języku angielskim, a poprawki są mile widziane. Interfejs i wyniki narzędzi Revelix są po francusku.

## Szybki start

Wymaga Node.js 22.18 lub nowszego (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # sprawdza wszystkie silniki
node bin/revelix.mjs app.exe         # otwiera dowolny plik: tożsamość, zabezpieczenia, kolejne kroki
node bin/revelix.mjs ui              # lokalny interfejs WWW
```

<div>

Polecenie globalne: `npm install -g github:isneoz1/revelix`

## Używaj ze swoją AI (MCP)

</div>

```sh
revelix setup                    # pokazuje konfigurację dla każdego wykrytego klienta
revelix setup claude --write     # zapisuje ją (zachowywana jest kopia zapasowa)
```

<div>

Działa z Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline i LM Studio. Potem po prostu zapytaj własnymi słowami, na przykład: „Otwórz ten plik APK i wyjaśnij, co robią jego metody natywne”.

## Co potrafi

- **Kod natywny**: PE, ELF, Mach-O i 180 wariantów procesorów; pseudo-C z dekompilatora Ghidra skompilowanego do WebAssembly, emulacja, Z3, łatanie.
- **Kod zarządzany i kod bajtowy**: Rust, .NET (dekompilator C#), Java i Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Spakowane aplikacje**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (zdekompilowany), AutoHotkey, PS2EXE; instalatory Inno Setup i WiX Burn.
- **Firmware i systemy plików**: UEFI i Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, obrazy Androida — rozpakowywane rekurencyjnie.
- **Wykrywanie zagrożeń**: YARA-X, wskaźniki naruszenia (STIX 2.1, MISP, Suricata), możliwości powiązane z MITRE ATT&CK oraz `explain` prostymi słowami.
- **Zaufanie i łańcuch dostaw**: podpisy Authenticode, Apple, APK i JAR weryfikowane offline; SBOM (CycloneDX, SPDX) z OSV, CISA KEV i EPSS.
- **Informatyka śledcza i dane**: EVTX, rejestr, dzienniki audytu, SQLite, Parquet, pcap z odciskami TLS JA3 i JA4.
- **Współpraca**: importuje PDB i DWARF; eksportuje do IDA, Ghidra, Binary Ninja, rizin i x64dbg.

## Uczciwe ograniczenia

Dekompilator nie odda oryginalnego kodu źródłowego: nazwy i komentarze usunięte przez kompilator pozostają utracone. Wszystkie znane ograniczenia opisuje README w języku angielskim.

## Dowiedz się więcej

- [README po angielsku (wiążący)](../../README.md) · [README po francusku](../../README.fr.md)
- [Strona WWW i film demonstracyjny](https://isneoz1.github.io/revelix/)
- [Wszystkie narzędzia](../REFERENCE.md) · [MCP](../MCP.md) · [Jak pomóc](../../CONTRIBUTING.md)

Jeśli Revelix oszczędza Ci czas, ⭐ na GitHubie pomaga innym go znaleźć.

</div>
