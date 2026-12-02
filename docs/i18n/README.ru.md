<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <b>Русский</b> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**Открытая платформа обратной разработки, созданная для людей и ИИ-агентов.**

Декомпилируйте, исследуйте и объясняйте любые двоичные файлы — нативный код, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, прошивки и более 300 форматов файлов — одним движком, доступным как сервер MCP, командная строка и веб-интерфейс. Всё работает локально.

Создано и поддерживается [isneoz1](https://github.com/isneoz1) · свободное ПО с открытым исходным кодом (MIT) · версия 2.5.0 · 135 инструментов

> Эта страница — перевод, выполненный с помощью ИИ: эталоном служит английский README, исправления приветствуются. Интерфейс и вывод инструментов Revelix — на французском языке.

## Быстрый старт

Требуется Node.js 22.18 или новее (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # проверяет все движки
node bin/revelix.mjs app.exe         # открывает любой файл: идентификация, защиты, следующие шаги
node bin/revelix.mjs ui              # локальный веб-интерфейс
```

<div>

Глобальная команда: `npm install -g github:isneoz1/revelix`

## Используйте с вашим ИИ (MCP)

</div>

```sh
revelix setup                    # показывает конфигурацию для каждого найденного клиента
revelix setup claude --write     # записывает её (резервная копия сохраняется)
```

<div>

Работает с Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline и LM Studio. Затем просто спросите своими словами, например: «Открой этот APK и объясни, что делают его нативные методы».

## Что он умеет

- **Нативный код**: PE, ELF, Mach-O и 180 вариантов процессоров; псевдо-C из декомпилятора Ghidra, скомпилированного в WebAssembly, эмуляция, Z3, патчи.
- **Управляемый код и байт-код**: Rust, .NET (декомпилятор C#), Java и Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Упакованные приложения**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (декомпилированный), AutoHotkey, PS2EXE; установщики Inno Setup и WiX Burn.
- **Прошивки и файловые системы**: UEFI и Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, образы Android — рекурсивная распаковка.
- **Поиск угроз**: YARA-X, индикаторы компрометации (STIX 2.1, MISP, Suricata), возможности по MITRE ATT&CK и `explain` простыми словами.
- **Доверие и цепочка поставок**: подписи Authenticode, Apple, APK и JAR проверяются офлайн; SBOM (CycloneDX, SPDX) с OSV, CISA KEV и EPSS.
- **Криминалистика и данные**: EVTX, реестр, журналы аудита, SQLite, Parquet, pcap с отпечатками TLS JA3 и JA4.
- **Совместимость**: импорт PDB и DWARF; экспорт в IDA, Ghidra, Binary Ninja, rizin и x64dbg.

## Честные ограничения

Декомпилятор не может вернуть исходный код: имена и комментарии, стёртые компилятором, утрачены. Все известные ограничения перечислены в английском README.

## Подробнее

- [README на английском (эталон)](../../README.md) · [README на французском](../../README.fr.md)
- [Сайт и демо-видео](https://isneoz1.github.io/revelix/)
- [Все инструменты](../REFERENCE.md) · [MCP](../MCP.md) · [Как помочь](../../CONTRIBUTING.md)

Если Revelix экономит вам время, ⭐ на GitHub поможет другим его найти.

</div>
