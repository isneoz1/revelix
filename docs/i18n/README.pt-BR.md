<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <b>Português</b> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**A plataforma aberta de engenharia reversa feita para pessoas e agentes de IA.**

Descompile, explore e explique qualquer binário — código nativo, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware e mais de 300 formatos de arquivo — com um único motor, oferecido como servidor MCP, linha de comando e interface web. Tudo roda localmente.

Criado e mantido por [isneoz1](https://github.com/isneoz1) · livre e de código aberto (MIT) · versão 2.5.0 · 136 ferramentas

> Esta página é uma tradução feita com ajuda de IA: o README em inglês é a referência e correções são bem-vindas. A interface e as saídas das ferramentas do Revelix estão em francês.

## Início rápido

Requer Node.js 22.18 ou mais recente (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # verifica todos os motores
node bin/revelix.mjs app.exe         # abre qualquer arquivo: identidade, proteções, próximos passos
node bin/revelix.mjs ui              # interface web local
```

<div>

Comando global: `npm install -g github:isneoz1/revelix`

## Use com a sua IA (MCP)

</div>

```sh
revelix setup                    # mostra a configuração de cada cliente detectado
revelix setup claude --write     # grava a configuração (uma cópia de segurança é mantida)
```

<div>

Funciona com Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline e LM Studio. Depois é só pedir com suas palavras, por exemplo: “Abra este APK e explique o que fazem os seus métodos nativos.”

## O que ele faz

- **Código nativo**: PE, ELF, Mach-O e 180 variantes de processador; pseudo-C do descompilador do Ghidra compilado para WebAssembly, emulação, Z3, patches.
- **Código gerenciado e bytecode**: Rust, .NET (descompilador C#), Java e Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Aplicações empacotadas**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (descompilado), AutoHotkey, PS2EXE; instaladores Inno Setup e WiX Burn.
- **Firmware e sistemas de arquivos**: UEFI e Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, imagens Android — extraídos recursivamente.
- **Caça a ameaças**: YARA-X, indicadores de comprometimento (STIX 2.1, MISP, Suricata), capacidades ligadas ao MITRE ATT&CK e `explain` em linguagem simples.
- **Confiança e cadeia de suprimentos**: assinaturas Authenticode, Apple, APK e JAR verificadas offline; SBOM (CycloneDX, SPDX) com OSV, CISA KEV e EPSS.
- **Perícia e dados**: EVTX, registro do Windows, logs de auditoria, SQLite, Parquet, pcap com impressões TLS JA3 e JA4.
- **Interoperabilidade**: importa PDB e DWARF; exporta para IDA, Ghidra, Binary Ninja, rizin e x64dbg.

## Limites honestos

Um descompilador não devolve o código-fonte original: nomes e comentários apagados pelo compilador ficam perdidos. Todos os limites conhecidos estão no README em inglês.

## Saiba mais

- [README em inglês (referência)](../../README.md) · [README em francês](../../README.fr.md)
- [Site e vídeo de demonstração](https://isneoz1.github.io/revelix/)
- [Todas as ferramentas](../REFERENCE.md) · [MCP](../MCP.md) · [Contribuir](../../CONTRIBUTING.md)

Se o Revelix economiza seu tempo, uma ⭐ no GitHub ajuda outras pessoas a encontrá-lo.

</div>
