<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <b>العربية</b> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div dir="rtl">

# Revelix

**منصة الهندسة العكسية المفتوحة المصممة للبشر ولوكلاء الذكاء الاصطناعي.**

فكّ ترجمة أي ملف ثنائي واستكشفه واشرحه — الشيفرة الأصلية وRust و.NET وJava/Android وiOS وPython وWebAssembly وGo والبرامج الثابتة وأكثر من 300 صيغة ملفات — بمحرك واحد يُقدَّم كخادم MCP وسطر أوامر وواجهة ويب. كل شيء يعمل محليًا.

أنشأه ويصونه [isneoz1](https://github.com/isneoz1) · مجاني ومفتوح المصدر (MIT) · الإصدار 2.5.0 · 136 أداة

> هذه الصفحة ترجمة أُنجزت بمساعدة الذكاء الاصطناعي: المرجع هو ملف README الإنجليزي، والتصحيحات مرحَّب بها. واجهة Revelix ومخرجات أدواته باللغة الفرنسية.

## البدء السريع

يتطلب Node.js 22.18 أو أحدث (Windows وLinux وmacOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # يفحص جميع المحركات
node bin/revelix.mjs app.exe         # يفتح أي ملف: الهوية والحمايات والخطوات التالية
node bin/revelix.mjs ui              # واجهة ويب محلية
```

<div dir="rtl">

أمر عام: `npm install -g github:isneoz1/revelix`

## استخدمه مع ذكائك الاصطناعي (MCP)

</div>

```sh
revelix setup                    # يعرض الإعداد لكل عميل مُكتشَف
revelix setup claude --write     # يكتب الإعداد (مع الاحتفاظ بنسخة احتياطية)
```

<div dir="rtl">

يعمل مع Claude Code وClaude Desktop وCursor وVS Code وWindsurf وGemini CLI وCodex CLI وOpenCode وZed وCline وLM Studio. ثم اسأل بكلماتك، مثلًا: «افتح ملف APK هذا واشرح ما تفعله دواله الأصلية».

## ماذا يفعل

- **الشيفرة الأصلية**: PE وELF وMach-O و180 نوعًا من المعالجات؛ شيفرة C تقريبية من مفكّك Ghidra المترجَم إلى WebAssembly، ومحاكاة، وZ3، وترقيع.
- **الشيفرة المُدارة والشيفرة الوسيطة**: Rust و.NET (مفكّك C#) وJava وAndroid (APK وDEX وJNI) وiOS وPython 2.7–3.14 وWebAssembly وGo وLua وErlang.
- **التطبيقات المحزومة**: Bun وpkg وnexe وNode.js SEA و.NET single-file وAutoIt (مفكوك الترجمة) وAutoHotkey وPS2EXE؛ ومثبّتات Inno Setup وWiX Burn.
- **البرامج الثابتة وأنظمة الملفات**: UEFI وSecure Boot وESP32 وCortex-M وsquashfs وext4 وAPFS وصور Android — تُستخرَج بشكل متكرر.
- **تعقّب التهديدات**: YARA-X ومؤشرات الاختراق (STIX 2.1 وMISP وSuricata) وقدرات مربوطة بـ MITRE ATT&CK و`explain` بكلمات بسيطة.
- **الثقة وسلسلة التوريد**: تواقيع Authenticode وApple وAPK وJAR يُتحقَّق منها دون اتصال؛ قائمة مكونات SBOM (CycloneDX وSPDX) مع OSV وCISA KEV وEPSS.
- **التحليل الجنائي والبيانات**: EVTX والسجل وسجلات التدقيق وSQLite وParquet وpcap مع بصمات TLS من نوع JA3 وJA4.
- **التوافق**: يستورد PDB وDWARF؛ ويصدّر إلى IDA وGhidra وBinary Ninja وrizin وx64dbg.

## حدود صريحة

لا يستطيع أي مفكّك ترجمة إعادة الشيفرة المصدرية الأصلية: الأسماء والتعليقات التي حذفها المترجم تبقى مفقودة. جميع الحدود المعروفة مذكورة في ملف README الإنجليزي.

## للمزيد

- [README بالإنجليزية (المرجع)](../../README.md) · [README بالفرنسية](../../README.fr.md)
- [الموقع والفيديو التوضيحي](https://isneoz1.github.io/revelix/)
- [جميع الأدوات](../REFERENCE.md) · [MCP](../MCP.md) · [المساهمة](../../CONTRIBUTING.md)

إذا وفّر لك Revelix الوقت، فإن ⭐ على GitHub تساعد الآخرين في العثور عليه.

</div>
