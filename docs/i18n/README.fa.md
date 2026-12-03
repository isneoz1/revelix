<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <b>فارسی</b> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div dir="rtl">

# Revelix

**سکوی باز مهندسی معکوس، ساخته‌شده برای انسان‌ها و عامل‌های هوش مصنوعی.**

هر فایل باینری را دی‌کامپایل، کاوش و توضیح دهید — کد بومی، Rust، .NET، Java/Android، iOS، Python، WebAssembly، Go، میان‌افزار و بیش از ۳۰۰ قالب فایل — با یک موتور واحد که به‌صورت سرور MCP، خط فرمان و رابط وب ارائه می‌شود. همه‌چیز به‌صورت محلی اجرا می‌شود.

ساخته و نگهداری‌شده توسط [isneoz1](https://github.com/isneoz1) · آزاد و متن‌باز (MIT) · نسخه 2.5.0 · 136 ابزار

> این صفحه ترجمه‌ای است که با کمک هوش مصنوعی انجام شده است: مرجع، README انگلیسی است و اصلاحات پذیرفته می‌شوند. رابط کاربری و خروجی ابزارهای Revelix به زبان فرانسوی است.

## شروع سریع

به Node.js نسخهٔ 22.18 یا جدیدتر نیاز دارد (Windows، Linux، macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # همهٔ موتورها را بررسی می‌کند
node bin/revelix.mjs app.exe         # هر فایلی را باز می‌کند: هویت، حفاظت‌ها، گام‌های بعدی
node bin/revelix.mjs ui              # رابط وب محلی
```

<div dir="rtl">

فرمان سراسری: `npm install -g github:isneoz1/revelix`

## با هوش مصنوعی خود به کار ببرید (MCP)

</div>

```sh
revelix setup                    # پیکربندی هر کلاینت شناسایی‌شده را نشان می‌دهد
revelix setup claude --write     # آن را می‌نویسد (یک نسخهٔ پشتیبان نگه داشته می‌شود)
```

<div dir="rtl">

با Claude Code، Claude Desktop، Cursor، VS Code، Windsurf، Gemini CLI، Codex CLI، OpenCode، Zed، Cline و LM Studio کار می‌کند. سپس به زبان خودتان بپرسید، برای نمونه: «این APK را باز کن و توضیح بده متدهای بومی آن چه می‌کنند.»

## چه کارهایی می‌کند

- **کد بومی**: PE، ELF، Mach-O و ۱۸۰ گونهٔ پردازنده؛ شبه‌C از دی‌کامپایلر Ghidra که به WebAssembly کامپایل شده، شبیه‌سازی، Z3، وصله‌کردن.
- **کد مدیریت‌شده و بایت‌کد**: Rust، .NET (دی‌کامپایلر C#)، Java و Android (APK، DEX، JNI)، iOS، Python 2.7–3.14، WebAssembly، Go، Lua، Erlang.
- **برنامه‌های بسته‌بندی‌شده**: Bun، pkg، nexe، Node.js SEA، .NET single-file، AutoIt (دی‌کامپایل‌شده)، AutoHotkey، PS2EXE؛ نصب‌کننده‌های Inno Setup و WiX Burn.
- **میان‌افزار و سامانه‌های فایل**: UEFI و Secure Boot، ESP32، Cortex-M، squashfs، ext4، APFS، ایمیج‌های Android — به‌صورت بازگشتی استخراج می‌شوند.
- **شکار تهدید**: YARA-X، شاخص‌های نفوذ (STIX 2.1، MISP، Suricata)، توانایی‌های نگاشته‌شده به MITRE ATT&CK و `explain` به زبان ساده.
- **اعتماد و زنجیرهٔ تأمین**: امضاهای Authenticode، Apple، APK و JAR به‌صورت آفلاین بررسی می‌شوند؛ SBOM (CycloneDX، SPDX) همراه با OSV، CISA KEV و EPSS.
- **جرم‌شناسی دیجیتال و داده**: EVTX، رجیستری، گزارش‌های ممیزی، SQLite، Parquet، pcap با اثرانگشت‌های TLS از نوع JA3 و JA4.
- **هم‌کنش‌پذیری**: PDB و DWARF را وارد می‌کند؛ به IDA، Ghidra، Binary Ninja، rizin و x64dbg صادر می‌کند.

## محدودیت‌های صادقانه

هیچ دی‌کامپایلری نمی‌تواند کد منبع اصلی را بازگرداند: نام‌ها و توضیحاتی که کامپایلر پاک کرده از دست رفته‌اند. همهٔ محدودیت‌های شناخته‌شده در README انگلیسی آمده است.

## بیشتر بدانید

- [README انگلیسی (مرجع)](../../README.md) · [README فرانسوی](../../README.fr.md)
- [وب‌سایت و ویدیوی نمایشی](https://isneoz1.github.io/revelix/)
- [همهٔ ابزارها](../REFERENCE.md) · [MCP](../MCP.md) · [مشارکت](../../CONTRIBUTING.md)

اگر Revelix در وقت شما صرفه‌جویی می‌کند، یک ⭐ در GitHub به دیگران کمک می‌کند آن را پیدا کنند.

</div>
