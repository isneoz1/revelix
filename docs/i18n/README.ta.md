<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <b>தமிழ்</b> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**மனிதர்களுக்கும் செயற்கை நுண்ணறிவு முகவர்களுக்கும் உருவாக்கப்பட்ட திறந்த தலைகீழ்ப் பொறியியல் தளம்.**

எந்த இருமக் கோப்பையும் சிதைத்தொகுத்து, ஆராய்ந்து, விளக்குங்கள் — நேட்டிவ் குறியீடு, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, நிலைப்பொருள் மற்றும் 300க்கும் மேற்பட்ட கோப்பு வடிவங்கள் — ஒரே இயந்திரத்துடன்; இது MCP சேவையகம், கட்டளை வரி, இணைய இடைமுகம் என வழங்கப்படுகிறது. அனைத்தும் உள்ளூரில் இயங்கும்.

[isneoz1](https://github.com/isneoz1) உருவாக்கிப் பராமரிக்கிறார் · இலவசம், திறந்த மூலம் (MIT) · பதிப்பு 2.5.0 · 136 கருவிகள்

> இந்தப் பக்கம் செயற்கை நுண்ணறிவின் உதவியுடன் செய்யப்பட்ட மொழிபெயர்ப்பு: ஆங்கில README-யே மூல ஆவணம்; திருத்தங்கள் வரவேற்கப்படுகின்றன. Revelix-இன் இடைமுகமும் கருவிகளின் வெளியீடும் பிரெஞ்சு மொழியில் உள்ளன.

## விரைவுத் தொடக்கம்

Node.js 22.18 அல்லது அதற்குப் புதிய பதிப்பு தேவை (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # அனைத்து இயந்திரங்களையும் சரிபார்க்கிறது
node bin/revelix.mjs app.exe         # எந்தக் கோப்பையும் திறக்கிறது: அடையாளம், பாதுகாப்புகள், அடுத்த படிகள்
node bin/revelix.mjs ui              # உள்ளூர் இணைய இடைமுகம்
```

<div>

உலகளாவிய கட்டளை: `npm install -g github:isneoz1/revelix`

## உங்கள் செயற்கை நுண்ணறிவுடன் பயன்படுத்துங்கள் (MCP)

</div>

```sh
revelix setup                    # கண்டறியப்பட்ட ஒவ்வொரு கிளையன்டின் அமைப்பையும் காட்டுகிறது
revelix setup claude --write     # அமைப்பை எழுதுகிறது (ஒரு காப்புப் பிரதி வைக்கப்படும்)
```

<div>

Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline, LM Studio ஆகியவற்றுடன் செயல்படுகிறது. பிறகு உங்கள் சொந்த வார்த்தைகளில் கேளுங்கள், எடுத்துக்காட்டாக: “இந்த APK-ஐத் திறந்து அதன் நேட்டிவ் முறைகள் என்ன செய்கின்றன என்று விளக்கு.”

## இது என்ன செய்கிறது

- **நேட்டிவ் குறியீடு**: PE, ELF, Mach-O மற்றும் 180 செயலி வகைகள்; WebAssembly-க்குத் தொகுக்கப்பட்ட Ghidra சிதைத்தொகுப்பியிலிருந்து போலி-C, எமுலேஷன், Z3, பேட்சிங்.
- **நிர்வகிக்கப்பட்ட குறியீடு மற்றும் பைட்குறியீடு**: Rust, .NET (C# சிதைத்தொகுப்பி), Java மற்றும் Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **பொதி செய்யப்பட்ட பயன்பாடுகள்**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (சிதைத்தொகுக்கப்பட்டது), AutoHotkey, PS2EXE; Inno Setup மற்றும் WiX Burn நிறுவிகள்.
- **நிலைப்பொருள் மற்றும் கோப்பு முறைமைகள்**: UEFI மற்றும் Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, Android படிமங்கள் — அடுக்கடுக்காகப் பிரித்தெடுக்கப்படும்.
- **அச்சுறுத்தல் வேட்டை**: YARA-X, சமரசக் குறிகாட்டிகள் (STIX 2.1, MISP, Suricata), MITRE ATT&CK உடன் இணைக்கப்பட்ட திறன்கள், எளிய சொற்களில் `explain`.
- **நம்பகத்தன்மை மற்றும் விநியோகச் சங்கிலி**: Authenticode, Apple, APK, JAR கையொப்பங்கள் இணைப்பின்றிச் சரிபார்க்கப்படுகின்றன; OSV, CISA KEV, EPSS உடன் SBOM (CycloneDX, SPDX).
- **தடயவியல் மற்றும் தரவு**: EVTX, பதிவேடு, தணிக்கைப் பதிவுகள், SQLite, Parquet, JA3 மற்றும் JA4 TLS கைரேகைகளுடன் pcap.
- **இயங்குதன்மை**: PDB, DWARF ஆகியவற்றை இறக்குமதி செய்கிறது; IDA, Ghidra, Binary Ninja, rizin, x64dbg ஆகியவற்றுக்கு ஏற்றுமதி செய்கிறது.

## நேர்மையான வரம்புகள்

எந்தச் சிதைத்தொகுப்பியும் அசல் மூலக் குறியீட்டைத் திரும்பத் தர முடியாது: தொகுப்பி அழித்த பெயர்களும் குறிப்புரைகளும் இழக்கப்படும். அறியப்பட்ட அனைத்து வரம்புகளும் ஆங்கில README-இல் உள்ளன.

## மேலும் அறிய

- [ஆங்கில README (மூல ஆவணம்)](../../README.md) · [பிரெஞ்சு README](../../README.fr.md)
- [இணையதளம் மற்றும் செயல்விளக்கக் காணொளி](https://isneoz1.github.io/revelix/)
- [அனைத்துக் கருவிகள்](../REFERENCE.md) · [MCP](../MCP.md) · [பங்களிக்க](../../CONTRIBUTING.md)

Revelix உங்கள் நேரத்தைச் சேமித்தால், GitHub-இல் ஒரு ⭐ மற்றவர்கள் அதைக் கண்டறிய உதவும்.

</div>
