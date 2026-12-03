<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <b>हिन्दी</b> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**इंसानों और एआई एजेंटों के लिए बना खुला रिवर्स-इंजीनियरिंग प्लेटफ़ॉर्म।**

किसी भी बाइनरी को डीकंपाइल करें, खोजें और समझाएँ — नेटिव कोड, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, फ़र्मवेयर और 300 से अधिक फ़ाइल फ़ॉर्मैट — एक ही इंजन से, जो MCP सर्वर, कमांड लाइन और वेब इंटरफ़ेस के रूप में उपलब्ध है। सब कुछ स्थानीय रूप से चलता है।

[isneoz1](https://github.com/isneoz1) द्वारा बनाया और संभाला गया · मुफ़्त और ओपन सोर्स (MIT) · संस्करण 2.5.0 · 136 टूल

> यह पृष्ठ एआई की मदद से किया गया अनुवाद है: अंग्रेज़ी README ही आधिकारिक है और सुधारों का स्वागत है। Revelix का इंटरफ़ेस और टूल का आउटपुट फ़्रेंच में है।

## जल्दी शुरू करें

Node.js 22.18 या नया संस्करण चाहिए (Windows, Linux, macOS)।

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # सभी इंजन जाँचता है
node bin/revelix.mjs app.exe         # कोई भी फ़ाइल खोलता है: पहचान, सुरक्षा उपाय, अगले कदम
node bin/revelix.mjs ui              # स्थानीय वेब इंटरफ़ेस
```

<div>

ग्लोबल कमांड: `npm install -g github:isneoz1/revelix`

## अपने एआई के साथ इस्तेमाल करें (MCP)

</div>

```sh
revelix setup                    # हर पहचाने गए क्लाइंट का कॉन्फ़िगरेशन दिखाता है
revelix setup claude --write     # उसे लिख देता है (एक बैकअप रखा जाता है)
```

<div>

यह Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline और LM Studio के साथ काम करता है। फिर अपने शब्दों में पूछें, जैसे: “इस APK को खोलो और बताओ कि इसके नेटिव मेथड क्या करते हैं।”

## यह क्या करता है

- **नेटिव कोड**: PE, ELF, Mach-O और 180 प्रोसेसर प्रकार; WebAssembly में कंपाइल किए गए Ghidra डीकंपाइलर से स्यूडो-C, इम्यूलेशन, Z3, पैचिंग।
- **मैनेज्ड कोड और बाइटकोड**: Rust, .NET (C# डीकंपाइलर), Java और Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang।
- **पैक किए गए ऐप्लिकेशन**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (डीकंपाइल किया हुआ), AutoHotkey, PS2EXE; Inno Setup और WiX Burn इंस्टॉलर।
- **फ़र्मवेयर और फ़ाइल सिस्टम**: UEFI और Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, Android इमेज — परत-दर-परत निकाले जाते हैं।
- **ख़तरों की खोज**: YARA-X, समझौते के संकेतक (STIX 2.1, MISP, Suricata), MITRE ATT&CK से जुड़ी क्षमताएँ और सरल शब्दों में `explain`।
- **भरोसा और सप्लाई चेन**: Authenticode, Apple, APK और JAR हस्ताक्षरों की ऑफ़लाइन जाँच; OSV, CISA KEV और EPSS के साथ SBOM (CycloneDX, SPDX)।
- **फ़ॉरेंसिक और डेटा**: EVTX, रजिस्ट्री, ऑडिट लॉग, SQLite, Parquet, JA3 और JA4 TLS फ़िंगरप्रिंट के साथ pcap।
- **इंटरऑपरेबिलिटी**: PDB और DWARF आयात करता है; IDA, Ghidra, Binary Ninja, rizin और x64dbg में निर्यात करता है।

## ईमानदार सीमाएँ

कोई भी डीकंपाइलर मूल सोर्स कोड वापस नहीं दे सकता: कंपाइलर द्वारा मिटाए गए नाम और टिप्पणियाँ खो जाती हैं। सभी ज्ञात सीमाएँ अंग्रेज़ी README में दी गई हैं।

## और जानें

- [अंग्रेज़ी README (आधिकारिक)](../../README.md) · [फ़्रेंच README](../../README.fr.md)
- [वेबसाइट और डेमो वीडियो](https://isneoz1.github.io/revelix/)
- [सभी टूल](../REFERENCE.md) · [MCP](../MCP.md) · [योगदान करें](../../CONTRIBUTING.md)

अगर Revelix आपका समय बचाता है, तो GitHub पर एक ⭐ दूसरों को इसे ढूँढने में मदद करता है।

</div>
