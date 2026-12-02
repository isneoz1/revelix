<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <b>বাংলা</b> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**মানুষ ও এআই এজেন্টদের জন্য তৈরি উন্মুক্ত রিভার্স-ইঞ্জিনিয়ারিং প্ল্যাটফর্ম।**

যেকোনো বাইনারি ডিকম্পাইল করুন, অনুসন্ধান করুন ও ব্যাখ্যা করুন — নেটিভ কোড, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, ফার্মওয়্যার এবং ৩০০টিরও বেশি ফাইল ফরম্যাট — একটিমাত্র ইঞ্জিন দিয়ে, যা MCP সার্ভার, কমান্ড লাইন ও ওয়েব ইন্টারফেস হিসেবে পাওয়া যায়। সবকিছু স্থানীয়ভাবে চলে।

[isneoz1](https://github.com/isneoz1)-এর তৈরি ও রক্ষণাবেক্ষণ করা · বিনামূল্যে ও ওপেন সোর্স (MIT) · সংস্করণ 2.5.0 · 135 টুল

> এই পৃষ্ঠাটি এআই-এর সাহায্যে করা অনুবাদ: ইংরেজি README-ই মূল সূত্র, সংশোধন স্বাগত। Revelix-এর ইন্টারফেস ও টুলের আউটপুট ফরাসি ভাষায়।

## দ্রুত শুরু

Node.js 22.18 বা নতুন সংস্করণ প্রয়োজন (Windows, Linux, macOS)।

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # সব ইঞ্জিন পরীক্ষা করে
node bin/revelix.mjs app.exe         # যেকোনো ফাইল খোলে: পরিচয়, সুরক্ষা, পরবর্তী ধাপ
node bin/revelix.mjs ui              # স্থানীয় ওয়েব ইন্টারফেস
```

<div>

গ্লোবাল কমান্ড: `npm install -g github:isneoz1/revelix`

## আপনার এআই-এর সঙ্গে ব্যবহার করুন (MCP)

</div>

```sh
revelix setup                    # শনাক্ত হওয়া প্রতিটি ক্লায়েন্টের কনফিগারেশন দেখায়
revelix setup claude --write     # কনফিগারেশন লিখে দেয় (একটি ব্যাকআপ রাখা হয়)
```

<div>

এটি Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline ও LM Studio-র সঙ্গে কাজ করে। তারপর নিজের ভাষায় জিজ্ঞেস করুন, যেমন: “এই APK খোলো এবং এর নেটিভ মেথডগুলো কী করে তা ব্যাখ্যা করো।”

## এটি কী করে

- **নেটিভ কোড**: PE, ELF, Mach-O ও ১৮০ ধরনের প্রসেসর; WebAssembly-তে কম্পাইল করা Ghidra ডিকম্পাইলার থেকে সিউডো-C, এমুলেশন, Z3, প্যাচিং।
- **ম্যানেজড কোড ও বাইটকোড**: Rust, .NET (C# ডিকম্পাইলার), Java ও Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang।
- **প্যাক করা অ্যাপ্লিকেশন**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (ডিকম্পাইল করা), AutoHotkey, PS2EXE; Inno Setup ও WiX Burn ইনস্টলার।
- **ফার্মওয়্যার ও ফাইল সিস্টেম**: UEFI ও Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, Android ইমেজ — ধাপে ধাপে বের করা হয়।
- **হুমকি অনুসন্ধান**: YARA-X, আপস-সূচক (STIX 2.1, MISP, Suricata), MITRE ATT&CK-এর সঙ্গে যুক্ত সক্ষমতা এবং সহজ ভাষায় `explain`।
- **আস্থা ও সাপ্লাই চেইন**: Authenticode, Apple, APK ও JAR স্বাক্ষর অফলাইনে যাচাই; OSV, CISA KEV ও EPSS-সহ SBOM (CycloneDX, SPDX)।
- **ফরেনসিক ও ডেটা**: EVTX, রেজিস্ট্রি, অডিট লগ, SQLite, Parquet, JA3 ও JA4 TLS ফিঙ্গারপ্রিন্টসহ pcap।
- **আন্তঃকার্যক্ষমতা**: PDB ও DWARF আমদানি করে; IDA, Ghidra, Binary Ninja, rizin ও x64dbg-তে রপ্তানি করে।

## সৎ সীমাবদ্ধতা

কোনো ডিকম্পাইলার মূল সোর্স কোড ফেরত দিতে পারে না: কম্পাইলার যে নাম ও মন্তব্য মুছে দেয় তা হারিয়ে যায়। সব জানা সীমাবদ্ধতা ইংরেজি README-তে দেওয়া আছে।

## আরও জানুন

- [ইংরেজি README (মূল সূত্র)](../../README.md) · [ফরাসি README](../../README.fr.md)
- [ওয়েবসাইট ও ডেমো ভিডিও](https://isneoz1.github.io/revelix/)
- [সব টুল](../REFERENCE.md) · [MCP](../MCP.md) · [অবদান রাখুন](../../CONTRIBUTING.md)

Revelix যদি আপনার সময় বাঁচায়, GitHub-এ একটি ⭐ অন্যদের এটি খুঁজে পেতে সাহায্য করে।

</div>
