<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <b>ไทย</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**แพลตฟอร์มวิศวกรรมย้อนกลับแบบเปิดที่สร้างขึ้นสำหรับมนุษย์และเอเจนต์ AI**

ดีคอมไพล์ สำรวจ และอธิบายไฟล์ไบนารีได้ทุกชนิด — โค้ดเนทีฟ, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, เฟิร์มแวร์ และรูปแบบไฟล์กว่า 300 แบบ — ด้วยเอนจินเดียว ให้บริการในรูปเซิร์ฟเวอร์ MCP, บรรทัดคำสั่ง และเว็บอินเทอร์เฟซ ทุกอย่างทำงานบนเครื่องของคุณเอง

สร้างและดูแลโดย [isneoz1](https://github.com/isneoz1) · ฟรีและเป็นโอเพนซอร์ส (MIT) · เวอร์ชัน 2.5.0 · 136 เครื่องมือ

> หน้านี้เป็นคำแปลที่ทำด้วยความช่วยเหลือของ AI: README ภาษาอังกฤษคือฉบับอ้างอิง และยินดีรับการแก้ไข อินเทอร์เฟซและผลลัพธ์ของเครื่องมือ Revelix เป็นภาษาฝรั่งเศส

## เริ่มต้นอย่างรวดเร็ว

ต้องใช้ Node.js 22.18 ขึ้นไป (Windows, Linux, macOS)

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # ตรวจสอบทุกเอนจิน
node bin/revelix.mjs app.exe         # เปิดไฟล์ใดก็ได้: ตัวตน การป้องกัน ขั้นตอนถัดไป
node bin/revelix.mjs ui              # เว็บอินเทอร์เฟซภายในเครื่อง
```

<div>

คำสั่งแบบส่วนกลาง: `npm install -g github:isneoz1/revelix`

## ใช้ร่วมกับ AI ของคุณ (MCP)

</div>

```sh
revelix setup                    # แสดงการตั้งค่าสำหรับไคลเอนต์แต่ละตัวที่ตรวจพบ
revelix setup claude --write     # เขียนการตั้งค่า (มีการเก็บสำเนาสำรองไว้)
```

<div>

ใช้งานได้กับ Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline และ LM Studio จากนั้นถามด้วยคำพูดของคุณเอง เช่น “เปิด APK นี้และอธิบายว่าเมธอดเนทีฟของมันทำอะไร”

## ทำอะไรได้บ้าง

- **โค้ดเนทีฟ**: PE, ELF, Mach-O และโปรเซสเซอร์ 180 แบบ; ซูโดซีจากดีคอมไพเลอร์ Ghidra ที่คอมไพล์เป็น WebAssembly, การจำลอง, Z3, การแพตช์
- **โค้ดแบบจัดการและไบต์โค้ด**: Rust, .NET (ดีคอมไพเลอร์ C#), Java และ Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang
- **แอปพลิเคชันที่ถูกแพ็ก**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (ดีคอมไพล์แล้ว), AutoHotkey, PS2EXE; ตัวติดตั้ง Inno Setup และ WiX Burn
- **เฟิร์มแวร์และระบบไฟล์**: UEFI และ Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, อิมเมจ Android — แตกไฟล์แบบเรียกซ้ำ
- **การล่าภัยคุกคาม**: YARA-X, ตัวบ่งชี้การถูกบุกรุก (STIX 2.1, MISP, Suricata), ความสามารถที่จับคู่กับ MITRE ATT&CK และ `explain` ด้วยภาษาง่าย ๆ
- **ความน่าเชื่อถือและห่วงโซ่อุปทาน**: ตรวจลายเซ็น Authenticode, Apple, APK และ JAR แบบออฟไลน์; SBOM (CycloneDX, SPDX) พร้อม OSV, CISA KEV และ EPSS
- **นิติวิทยาศาสตร์ดิจิทัลและข้อมูล**: EVTX, รีจิสทรี, บันทึกการตรวจสอบ, SQLite, Parquet, pcap พร้อมลายนิ้วมือ TLS แบบ JA3 และ JA4
- **การทำงานร่วมกัน**: นำเข้า PDB และ DWARF; ส่งออกไปยัง IDA, Ghidra, Binary Ninja, rizin และ x64dbg

## ข้อจำกัดที่บอกตรง ๆ

ดีคอมไพเลอร์ไม่สามารถคืนซอร์สโค้ดต้นฉบับได้: ชื่อและคอมเมนต์ที่คอมไพเลอร์ลบไปจะสูญหายไป ข้อจำกัดที่ทราบทั้งหมดอยู่ใน README ภาษาอังกฤษ

## เรียนรู้เพิ่มเติม

- [README ภาษาอังกฤษ (ฉบับอ้างอิง)](../../README.md) · [README ภาษาฝรั่งเศส](../../README.fr.md)
- [เว็บไซต์และวิดีโอสาธิต](https://isneoz1.github.io/revelix/)
- [เครื่องมือทั้งหมด](../REFERENCE.md) · [MCP](../MCP.md) · [ร่วมพัฒนา](../../CONTRIBUTING.md)

ถ้า Revelix ช่วยประหยัดเวลาของคุณ การกด ⭐ บน GitHub จะช่วยให้ผู้อื่นค้นพบมัน

</div>
