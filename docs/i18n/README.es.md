<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <b>Español</b> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**La plataforma abierta de ingeniería inversa creada para personas y agentes de IA.**

Descompila, explora y explica cualquier binario — código nativo, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware y más de 300 formatos de archivo — con un solo motor, disponible como servidor MCP, línea de comandos e interfaz web. Todo se ejecuta en local.

Creado y mantenido por [isneoz1](https://github.com/isneoz1) · libre y de código abierto (MIT) · versión 2.5.0 · 135 herramientas

> Esta página es una traducción hecha con ayuda de IA: el README en inglés es la referencia y las correcciones son bienvenidas. La interfaz y los resultados de las herramientas de Revelix están en francés.

## Inicio rápido

Requiere Node.js 22.18 o posterior (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # comprueba todos los motores
node bin/revelix.mjs app.exe         # abre cualquier archivo: identidad, protecciones, siguientes pasos
node bin/revelix.mjs ui              # interfaz web local
```

<div>

Comando global: `npm install -g github:isneoz1/revelix`

## Úsalo con tu IA (MCP)

</div>

```sh
revelix setup                    # muestra la configuración de cada cliente detectado
revelix setup claude --write     # la escribe (se guarda una copia de seguridad)
```

<div>

Funciona con Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline y LM Studio. Después pregunta con tus propias palabras, por ejemplo: «Abre este APK y explica qué hacen sus métodos nativos».

## Qué hace

- **Código nativo**: PE, ELF, Mach-O y 180 variantes de procesador; pseudo-C del descompilador de Ghidra compilado a WebAssembly, emulación, Z3, parches.
- **Código gestionado y bytecode**: Rust, .NET (descompilador C#), Java y Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Aplicaciones empaquetadas**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (descompilado), AutoHotkey, PS2EXE; instaladores Inno Setup y WiX Burn.
- **Firmware y sistemas de archivos**: UEFI y Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, imágenes Android — extraídos de forma recursiva.
- **Caza de amenazas**: YARA-X, indicadores de compromiso (STIX 2.1, MISP, Suricata), capacidades asociadas a MITRE ATT&CK y `explain` en lenguaje sencillo.
- **Confianza y cadena de suministro**: firmas Authenticode, Apple, APK y JAR verificadas sin conexión; SBOM (CycloneDX, SPDX) con OSV, CISA KEV y EPSS.
- **Análisis forense y datos**: EVTX, registro, registros de auditoría, SQLite, Parquet, pcap con huellas TLS JA3 y JA4.
- **Interoperabilidad**: importa PDB y DWARF; exporta a IDA, Ghidra, Binary Ninja, rizin y x64dbg.

## Límites honestos

Un descompilador no puede devolver el código fuente original: los nombres y comentarios borrados por el compilador se pierden. Todos los límites conocidos están en el README en inglés.

## Más información

- [README en inglés (referencia)](../../README.md) · [README en francés](../../README.fr.md)
- [Sitio web y vídeo de demostración](https://isneoz1.github.io/revelix/)
- [Todas las herramientas](../REFERENCE.md) · [MCP](../MCP.md) · [Contribuir](../../CONTRIBUTING.md)

Si Revelix te ahorra tiempo, una ⭐ en GitHub ayuda a que otros lo encuentren.

</div>
