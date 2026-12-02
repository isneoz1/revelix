<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <b>繁體中文</b> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**為人類與 AI 代理打造的開源逆向工程平台。**

反組譯、探索並解釋任何二進位檔——原生程式碼、Rust、.NET、Java/Android、iOS、Python、WebAssembly、Go、韌體以及 300 多種檔案格式——只需一個引擎，以 MCP 伺服器、命令列與網頁介面三種方式提供。一切都在本機執行。

由 [isneoz1](https://github.com/isneoz1) 建立並維護 · 免費開源（MIT） · 版本 2.5.0 · 135 個工具

> 本頁面是在 AI 協助下完成的翻譯：以英文 README 為準，歡迎指正。Revelix 的介面與工具輸出為法文。

## 快速開始

需要 Node.js 22.18 或更新版本（Windows、Linux、macOS）。

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # 檢查所有引擎
node bin/revelix.mjs app.exe         # 開啟任何檔案：身分、防護措施、後續步驟
node bin/revelix.mjs ui              # 本機網頁介面
```

<div>

全域指令： `npm install -g github:isneoz1/revelix`

## 搭配你的 AI 使用（MCP）

</div>

```sh
revelix setup                    # 顯示每個偵測到的用戶端設定
revelix setup claude --write     # 寫入設定（保留一份備份）
```

<div>

支援 Claude Code、Claude Desktop、Cursor、VS Code、Windsurf、Gemini CLI、Codex CLI、OpenCode、Zed、Cline 與 LM Studio。接著用你自己的話提問，例如：「開啟這個 APK，並說明它的原生方法做了什麼。」

## 功能

- **原生程式碼**：PE、ELF、Mach-O 與 180 種處理器變體；由編譯為 WebAssembly 的 Ghidra 反編譯器產生虛擬 C 程式碼，支援模擬、Z3 求解與修補。
- **受控程式碼與位元組碼**：Rust、.NET（C# 反編譯器）、Java 與 Android（APK、DEX、JNI）、iOS、Python 2.7–3.14、WebAssembly、Go、Lua、Erlang。
- **封裝應用程式**：Bun、pkg、nexe、Node.js SEA、.NET single-file、AutoIt（已反編譯）、AutoHotkey、PS2EXE；Inno Setup 與 WiX Burn 安裝程式。
- **韌體與檔案系統**：UEFI 與安全開機、ESP32、Cortex-M、squashfs、ext4、APFS、Android 映像檔——遞迴解出。
- **威脅獵捕**：YARA-X、入侵指標（STIX 2.1、MISP、Suricata）、對應 MITRE ATT&CK 的能力，以及用淺白語言說明的 `explain`。
- **信任與供應鏈**：離線驗證 Authenticode、Apple、APK 與 JAR 簽章；結合 OSV、CISA KEV 與 EPSS 的 SBOM（CycloneDX、SPDX）。
- **鑑識與資料**：EVTX、登錄檔、稽核記錄、SQLite、Parquet，以及具 JA3 與 JA4 TLS 指紋的 pcap。
- **互通性**：匯入 PDB 與 DWARF；匯出至 IDA、Ghidra、Binary Ninja、rizin 與 x64dbg。

## 誠實說明的限制

反編譯器無法還原原始原始碼：被編譯器抹去的名稱與註解無法找回。所有已知限制都列在英文 README 中。

## 了解更多

- [英文 README（以此為準）](../../README.md) · [法文 README](../../README.fr.md)
- [網站與示範影片](https://isneoz1.github.io/revelix/)
- [所有工具](../REFERENCE.md) · [MCP](../MCP.md) · [參與貢獻](../../CONTRIBUTING.md)

如果 Revelix 為你節省了時間，在 GitHub 上給一顆 ⭐ 能幫助更多人發現它。

</div>
