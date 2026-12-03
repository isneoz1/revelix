<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <b>简体中文</b> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**为人类和 AI 智能体打造的开源逆向工程平台。**

反编译、探索并解释任何二进制文件——原生代码、Rust、.NET、Java/Android、iOS、Python、WebAssembly、Go、固件以及 300 多种文件格式——只需一个引擎，以 MCP 服务器、命令行和 Web 界面三种方式提供。一切都在本地运行。

由 [isneoz1](https://github.com/isneoz1) 创建并维护 · 免费开源（MIT） · 版本 2.5.0 · 136 个工具

> 本页面是在 AI 协助下完成的翻译：以英文 README 为准，欢迎指正。Revelix 的界面和工具输出为法语。

## 快速开始

需要 Node.js 22.18 或更高版本（Windows、Linux、macOS）。

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # 检查所有引擎
node bin/revelix.mjs app.exe         # 打开任意文件：身份、防护措施、后续步骤
node bin/revelix.mjs ui              # 本地 Web 界面
```

<div>

全局命令： `npm install -g github:isneoz1/revelix`

## 与你的 AI 一起使用（MCP）

</div>

```sh
revelix setup                    # 显示每个已检测到的客户端的配置
revelix setup claude --write     # 写入配置（保留一份备份）
```

<div>

支持 Claude Code、Claude Desktop、Cursor、VS Code、Windsurf、Gemini CLI、Codex CLI、OpenCode、Zed、Cline 和 LM Studio。然后用你自己的话提问，例如：“打开这个 APK，解释它的原生方法做了什么。”

## 功能

- **原生代码**：PE、ELF、Mach-O 及 180 种处理器变体；由编译为 WebAssembly 的 Ghidra 反编译器生成伪 C 代码，支持仿真、Z3 求解和打补丁。
- **托管代码与字节码**：Rust、.NET（C# 反编译器）、Java 与 Android（APK、DEX、JNI）、iOS、Python 2.7–3.14、WebAssembly、Go、Lua、Erlang。
- **打包应用**：Bun、pkg、nexe、Node.js SEA、.NET single-file、AutoIt（已反编译）、AutoHotkey、PS2EXE；Inno Setup 与 WiX Burn 安装程序。
- **固件与文件系统**：UEFI 与安全启动、ESP32、Cortex-M、squashfs、ext4、APFS、Android 镜像——递归提取。
- **威胁狩猎**：YARA-X、入侵指标（STIX 2.1、MISP、Suricata）、映射到 MITRE ATT&CK 的能力，以及用通俗语言解释的 `explain`。
- **信任与供应链**：离线验证 Authenticode、Apple、APK 和 JAR 签名；结合 OSV、CISA KEV 和 EPSS 的 SBOM（CycloneDX、SPDX）。
- **取证与数据**：EVTX、注册表、审计日志、SQLite、Parquet，以及带 JA3 和 JA4 TLS 指纹的 pcap。
- **互操作**：导入 PDB 和 DWARF；导出到 IDA、Ghidra、Binary Ninja、rizin 和 x64dbg。

## 如实说明的局限

反编译器无法还原原始源代码：被编译器抹去的名称和注释无法找回。所有已知局限都列在英文 README 中。

## 了解更多

- [英文 README（以此为准）](../../README.md) · [法文 README](../../README.fr.md)
- [网站与演示视频](https://isneoz1.github.io/revelix/)
- [全部工具](../REFERENCE.md) · [MCP](../MCP.md) · [参与贡献](../../CONTRIBUTING.md)

如果 Revelix 为你节省了时间，在 GitHub 上点一颗 ⭐ 能帮助更多人发现它。

</div>
