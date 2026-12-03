<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <b>Українська</b> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**Відкрита платформа зворотної розробки, створена для людей і агентів ШІ.**

Декомпілюйте, досліджуйте й пояснюйте будь-який бінарний файл — нативний код, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, прошивки та понад 300 форматів файлів — одним рушієм, доступним як сервер MCP, командний рядок і вебінтерфейс. Усе працює локально.

Створено й підтримується [isneoz1](https://github.com/isneoz1) · вільне й відкрите програмне забезпечення (MIT) · версія 2.5.0 · 136 інструментів

> Ця сторінка — переклад, зроблений за допомогою ШІ: еталоном є англійський README, виправлення вітаються. Інтерфейс і результати інструментів Revelix — французькою мовою.

## Швидкий старт

Потрібен Node.js 22.18 або новіший (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # перевіряє всі рушії
node bin/revelix.mjs app.exe         # відкриває будь-який файл: ідентичність, захисти, наступні кроки
node bin/revelix.mjs ui              # локальний вебінтерфейс
```

<div>

Глобальна команда: `npm install -g github:isneoz1/revelix`

## Використовуйте з вашим ШІ (MCP)

</div>

```sh
revelix setup                    # показує конфігурацію для кожного знайденого клієнта
revelix setup claude --write     # записує її (резервна копія зберігається)
```

<div>

Працює з Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline і LM Studio. Потім просто запитайте своїми словами, наприклад: «Відкрий цей APK і поясни, що роблять його нативні методи».

## Що він уміє

- **Нативний код**: PE, ELF, Mach-O і 180 варіантів процесорів; псевдо-C з декомпілятора Ghidra, скомпільованого у WebAssembly, емуляція, Z3, патчі.
- **Керований код і байт-код**: Rust, .NET (декомпілятор C#), Java та Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Упаковані застосунки**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (декомпільований), AutoHotkey, PS2EXE; інсталятори Inno Setup і WiX Burn.
- **Прошивки та файлові системи**: UEFI і Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, образи Android — рекурсивне розпакування.
- **Пошук загроз**: YARA-X, індикатори компрометації (STIX 2.1, MISP, Suricata), можливості за MITRE ATT&CK і `explain` простими словами.
- **Довіра й ланцюг постачання**: підписи Authenticode, Apple, APK і JAR перевіряються офлайн; SBOM (CycloneDX, SPDX) з OSV, CISA KEV і EPSS.
- **Криміналістика й дані**: EVTX, реєстр, журнали аудиту, SQLite, Parquet, pcap з відбитками TLS JA3 і JA4.
- **Сумісність**: імпорт PDB і DWARF; експорт в IDA, Ghidra, Binary Ninja, rizin і x64dbg.

## Чесні обмеження

Декомпілятор не може повернути оригінальний вихідний код: імена й коментарі, стерті компілятором, втрачено. Усі відомі обмеження перелічено в англійському README.

## Докладніше

- [README англійською (еталон)](../../README.md) · [README французькою](../../README.fr.md)
- [Сайт і демо-відео](https://isneoz1.github.io/revelix/)
- [Усі інструменти](../REFERENCE.md) · [MCP](../MCP.md) · [Як долучитися](../../CONTRIBUTING.md)

Якщо Revelix заощаджує вам час, ⭐ на GitHub допоможе іншим його знайти.

</div>
