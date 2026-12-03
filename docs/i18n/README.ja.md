<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <b>日本語</b> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**人間と AI エージェントのために作られた、オープンなリバースエンジニアリング・プラットフォーム。**

あらゆるバイナリを逆コンパイルし、探索し、説明します — ネイティブコード、Rust、.NET、Java/Android、iOS、Python、WebAssembly、Go、ファームウェア、そして 300 以上のファイル形式 — を一つのエンジンで。MCP サーバー、コマンドライン、Web インターフェースとして提供され、すべてローカルで動作します。

[isneoz1](https://github.com/isneoz1) が作成・保守 · 無料のオープンソース (MIT) · バージョン 2.5.0 · 136 個のツール

> このページは AI の支援を受けて作成した翻訳です。英語版 README が正本であり、修正は歓迎します。Revelix のインターフェースとツールの出力はフランス語です。

## クイックスタート

Node.js 22.18 以降が必要です (Windows、Linux、macOS)。

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # すべてのエンジンを確認
node bin/revelix.mjs app.exe         # 任意のファイルを開く: 識別、保護機構、次の手順
node bin/revelix.mjs ui              # ローカル Web インターフェース
```

<div>

グローバルコマンド: `npm install -g github:isneoz1/revelix`

## お使いの AI と一緒に使う (MCP)

</div>

```sh
revelix setup                    # 検出された各クライアントの設定を表示
revelix setup claude --write     # 設定を書き込む (バックアップを保持)
```

<div>

Claude Code、Claude Desktop、Cursor、VS Code、Windsurf、Gemini CLI、Codex CLI、OpenCode、Zed、Cline、LM Studio で動作します。あとは自分の言葉で質問するだけです。例: 「この APK を開いて、ネイティブメソッドが何をしているか説明して」

## できること

- **ネイティブコード**: PE、ELF、Mach-O と 180 種類のプロセッサ。WebAssembly にコンパイルした Ghidra デコンパイラによる疑似 C、エミュレーション、Z3、パッチ適用。
- **マネージドコードとバイトコード**: Rust、.NET (C# デコンパイラ)、Java と Android (APK、DEX、JNI)、iOS、Python 2.7–3.14、WebAssembly、Go、Lua、Erlang。
- **パッケージ化されたアプリ**: Bun、pkg、nexe、Node.js SEA、.NET single-file、AutoIt (逆コンパイル)、AutoHotkey、PS2EXE。Inno Setup と WiX Burn のインストーラー。
- **ファームウェアとファイルシステム**: UEFI とセキュアブート、ESP32、Cortex-M、squashfs、ext4、APFS、Android イメージ — 再帰的に展開。
- **脅威ハンティング**: YARA-X、侵害の痕跡 (STIX 2.1、MISP、Suricata)、MITRE ATT&CK に対応づけた能力、平易な言葉で説明する `explain`。
- **信頼とサプライチェーン**: Authenticode、Apple、APK、JAR の署名をオフラインで検証。OSV、CISA KEV、EPSS と連携した SBOM (CycloneDX、SPDX)。
- **フォレンジックとデータ**: EVTX、レジストリ、監査ログ、SQLite、Parquet、JA3・JA4 の TLS フィンガープリント付き pcap。
- **相互運用**: PDB と DWARF を取り込み、IDA、Ghidra、Binary Ninja、rizin、x64dbg へ書き出し。

## 正直な限界

デコンパイラは元のソースコードを取り戻せません。コンパイラが消した名前やコメントは失われたままです。既知の限界はすべて英語版 README に記載しています。

## さらに詳しく

- [英語版 README (正本)](../../README.md) · [フランス語版 README](../../README.fr.md)
- [Web サイトとデモ動画](https://isneoz1.github.io/revelix/)
- [すべてのツール](../REFERENCE.md) · [MCP](../MCP.md) · [貢献する](../../CONTRIBUTING.md)

Revelix が時間の節約に役立ったら、GitHub の ⭐ がほかの人に見つけてもらう助けになります。

</div>
