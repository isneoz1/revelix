<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <b>اردو</b> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div dir="rtl">

# Revelix

**انسانوں اور اے آئی ایجنٹس کے لیے بنایا گیا اوپن ریورس انجینئرنگ پلیٹ فارم۔**

کسی بھی بائنری فائل کو ڈی کمپائل کریں، دریافت کریں اور سمجھیں — نیٹو کوڈ، Rust، .NET، Java/Android، iOS، Python، WebAssembly، Go، فرم ویئر اور 300 سے زیادہ فائل فارمیٹس — ایک ہی انجن کے ساتھ، جو MCP سرور، کمانڈ لائن اور ویب انٹرفیس کے طور پر دستیاب ہے۔ سب کچھ مقامی طور پر چلتا ہے۔

[isneoz1](https://github.com/isneoz1) کا بنایا اور برقرار رکھا ہوا · آزاد اور اوپن سورس (MIT) · ورژن 2.5.0 · 135 ٹولز

> یہ صفحہ اے آئی کی مدد سے کیا گیا ترجمہ ہے: حوالہ انگریزی README ہے اور اصلاحات کا خیرمقدم ہے۔ Revelix کا انٹرفیس اور ٹولز کے نتائج فرانسیسی زبان میں ہیں۔

## فوری آغاز

Node.js 22.18 یا اس سے نیا ورژن درکار ہے (Windows، Linux، macOS)۔

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # تمام انجنوں کی جانچ کرتا ہے
node bin/revelix.mjs app.exe         # کوئی بھی فائل کھولتا ہے: شناخت، حفاظتی تدابیر، اگلے اقدامات
node bin/revelix.mjs ui              # مقامی ویب انٹرفیس
```

<div dir="rtl">

عالمی کمانڈ: `npm install -g github:isneoz1/revelix`

## اپنے اے آئی کے ساتھ استعمال کریں (MCP)

</div>

```sh
revelix setup                    # ہر دریافت شدہ کلائنٹ کی ترتیب دکھاتا ہے
revelix setup claude --write     # ترتیب لکھ دیتا ہے (ایک بیک اپ محفوظ رہتا ہے)
```

<div dir="rtl">

یہ Claude Code، Claude Desktop، Cursor، VS Code، Windsurf، Gemini CLI، Codex CLI، OpenCode، Zed، Cline اور LM Studio کے ساتھ کام کرتا ہے۔ پھر اپنے الفاظ میں پوچھیں، مثلاً: “یہ APK کھولو اور بتاؤ کہ اس کے نیٹو میتھڈز کیا کرتے ہیں۔”

## یہ کیا کرتا ہے

- **نیٹو کوڈ**: PE، ELF، Mach-O اور 180 پروسیسر اقسام؛ WebAssembly میں کمپائل شدہ Ghidra ڈی کمپائلر سے سیوڈو C، ایمولیشن، Z3، پیچنگ۔
- **منظم کوڈ اور بائٹ کوڈ**: Rust، .NET (C# ڈی کمپائلر)، Java اور Android (APK، DEX، JNI)، iOS، Python 2.7–3.14، WebAssembly، Go، Lua، Erlang۔
- **پیک شدہ ایپلیکیشنز**: Bun، pkg، nexe، Node.js SEA، .NET single-file، AutoIt (ڈی کمپائل شدہ)، AutoHotkey، PS2EXE؛ Inno Setup اور WiX Burn انسٹالرز۔
- **فرم ویئر اور فائل سسٹمز**: UEFI اور Secure Boot، ESP32، Cortex-M، squashfs، ext4، APFS، Android امیجز — بار بار کھول کر نکالے جاتے ہیں۔
- **خطرات کی تلاش**: YARA-X، سمجھوتے کے اشارے (STIX 2.1، MISP، Suricata)، MITRE ATT&CK سے منسلک صلاحیتیں اور سادہ الفاظ میں `explain`۔
- **اعتماد اور سپلائی چین**: Authenticode، Apple، APK اور JAR دستخطوں کی آف لائن تصدیق؛ OSV، CISA KEV اور EPSS کے ساتھ SBOM (CycloneDX، SPDX)۔
- **فارنزک اور ڈیٹا**: EVTX، رجسٹری، آڈٹ لاگز، SQLite، Parquet، JA3 اور JA4 TLS فنگر پرنٹس کے ساتھ pcap۔
- **باہمی مطابقت**: PDB اور DWARF درآمد کرتا ہے؛ IDA، Ghidra، Binary Ninja، rizin اور x64dbg میں برآمد کرتا ہے۔

## دیانت دارانہ حدود

کوئی ڈی کمپائلر اصل سورس کوڈ واپس نہیں دے سکتا: کمپائلر کے مٹائے ہوئے نام اور تبصرے ضائع ہو جاتے ہیں۔ تمام معلوم حدود انگریزی README میں درج ہیں۔

## مزید جانیں

- [انگریزی README (حوالہ)](../../README.md) · [فرانسیسی README](../../README.fr.md)
- [ویب سائٹ اور ڈیمو ویڈیو](https://isneoz1.github.io/revelix/)
- [تمام ٹولز](../REFERENCE.md) · [MCP](../MCP.md) · [تعاون کریں](../../CONTRIBUTING.md)

اگر Revelix آپ کا وقت بچاتا ہے تو GitHub پر ایک ⭐ دوسروں کو اسے تلاش کرنے میں مدد دیتا ہے۔

</div>
