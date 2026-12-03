<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <b>한국어</b> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**사람과 AI 에이전트를 위해 만든 오픈 리버스 엔지니어링 플랫폼.**

네이티브 코드, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, 펌웨어 그리고 300개 이상의 파일 형식까지 — 어떤 바이너리든 하나의 엔진으로 디컴파일하고 탐색하고 설명합니다. MCP 서버, 명령줄, 웹 인터페이스로 제공되며 모든 작업은 로컬에서 실행됩니다.

[isneoz1](https://github.com/isneoz1)이 만들고 관리합니다 · 무료 오픈 소스 (MIT) · 버전 2.5.0 · 136 개 도구

> 이 페이지는 AI의 도움을 받아 번역했습니다. 영어 README가 기준이며 수정 제안을 환영합니다. Revelix의 인터페이스와 도구 출력은 프랑스어입니다.

## 빠른 시작

Node.js 22.18 이상이 필요합니다 (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # 모든 엔진 점검
node bin/revelix.mjs app.exe         # 어떤 파일이든 열기: 식별, 보호 기법, 다음 단계
node bin/revelix.mjs ui              # 로컬 웹 인터페이스
```

<div>

전역 명령: `npm install -g github:isneoz1/revelix`

## 내 AI와 함께 사용하기 (MCP)

</div>

```sh
revelix setup                    # 감지된 각 클라이언트의 설정 표시
revelix setup claude --write     # 설정 기록 (백업 보관)
```

<div>

Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline, LM Studio에서 작동합니다. 그런 다음 평소 말로 물어보세요. 예: “이 APK를 열고 네이티브 메서드가 무엇을 하는지 설명해 줘.”

## 주요 기능

- **네이티브 코드**: PE, ELF, Mach-O와 180가지 프로세서 변형. WebAssembly로 컴파일한 Ghidra 디컴파일러의 의사 C 코드, 에뮬레이션, Z3, 패치.
- **관리 코드와 바이트코드**: Rust, .NET (C# 디컴파일러), Java와 Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **패키징된 애플리케이션**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (디컴파일), AutoHotkey, PS2EXE. Inno Setup과 WiX Burn 설치 프로그램.
- **펌웨어와 파일 시스템**: UEFI와 Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, Android 이미지 — 재귀적으로 추출.
- **위협 헌팅**: YARA-X, 침해 지표 (STIX 2.1, MISP, Suricata), MITRE ATT&CK에 연결된 기능, 쉬운 말로 설명하는 `explain`.
- **신뢰와 공급망**: Authenticode, Apple, APK, JAR 서명을 오프라인으로 검증. OSV, CISA KEV, EPSS와 연동한 SBOM (CycloneDX, SPDX).
- **포렌식과 데이터**: EVTX, 레지스트리, 감사 로그, SQLite, Parquet, JA3·JA4 TLS 지문을 포함한 pcap.
- **상호 운용**: PDB와 DWARF 가져오기, IDA, Ghidra, Binary Ninja, rizin, x64dbg로 내보내기.

## 솔직한 한계

디컴파일러는 원래 소스 코드를 되돌려 주지 못합니다. 컴파일러가 지운 이름과 주석은 사라진 채로 남습니다. 알려진 모든 한계는 영어 README에 정리되어 있습니다.

## 더 알아보기

- [영어 README (기준)](../../README.md) · [프랑스어 README](../../README.fr.md)
- [웹사이트와 데모 영상](https://isneoz1.github.io/revelix/)
- [모든 도구](../REFERENCE.md) · [MCP](../MCP.md) · [기여하기](../../CONTRIBUTING.md)

Revelix가 시간을 아껴 주었다면, GitHub의 ⭐ 하나가 다른 사람들이 찾는 데 도움이 됩니다.

</div>
