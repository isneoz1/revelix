<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <b>Tiếng Việt</b> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.sw.md">Kiswahili</a></p>

<div>

# Revelix

**Nền tảng dịch ngược mã nguồn mở dành cho con người và tác tử AI.**

Dịch ngược, khám phá và giải thích mọi tệp nhị phân — mã gốc, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware và hơn 300 định dạng tệp — chỉ với một bộ máy, cung cấp dưới dạng máy chủ MCP, dòng lệnh và giao diện web. Mọi thứ chạy cục bộ.

Được tạo và duy trì bởi [isneoz1](https://github.com/isneoz1) · miễn phí và mã nguồn mở (MIT) · phiên bản 2.5.0 · 136 công cụ

> Trang này là bản dịch được thực hiện với sự hỗ trợ của AI: README tiếng Anh là bản gốc tham chiếu và mọi góp ý chỉnh sửa đều được hoan nghênh. Giao diện và kết quả của các công cụ Revelix bằng tiếng Pháp.

## Bắt đầu nhanh

Cần Node.js 22.18 trở lên (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # kiểm tra mọi bộ máy
node bin/revelix.mjs app.exe         # mở bất kỳ tệp nào: nhận dạng, cơ chế bảo vệ, bước tiếp theo
node bin/revelix.mjs ui              # giao diện web cục bộ
```

<div>

Lệnh toàn cục: `npm install -g github:isneoz1/revelix`

## Dùng cùng AI của bạn (MCP)

</div>

```sh
revelix setup                    # hiển thị cấu hình cho từng ứng dụng khách được phát hiện
revelix setup claude --write     # ghi cấu hình (có giữ bản sao lưu)
```

<div>

Hoạt động với Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline và LM Studio. Sau đó chỉ cần hỏi bằng lời của bạn, ví dụ: “Mở tệp APK này và giải thích các phương thức native của nó làm gì.”

## Những gì nó làm

- **Mã gốc**: PE, ELF, Mach-O và 180 biến thể bộ xử lý; giả mã C từ trình dịch ngược Ghidra biên dịch sang WebAssembly, giả lập, Z3, vá lỗi.
- **Mã được quản lý và bytecode**: Rust, .NET (trình dịch ngược C#), Java và Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Ứng dụng được đóng gói**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (đã dịch ngược), AutoHotkey, PS2EXE; trình cài đặt Inno Setup và WiX Burn.
- **Firmware và hệ thống tệp**: UEFI và Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, ảnh Android — được giải nén đệ quy.
- **Săn tìm mối đe dọa**: YARA-X, chỉ dấu xâm nhập (STIX 2.1, MISP, Suricata), năng lực ánh xạ sang MITRE ATT&CK và `explain` bằng lời dễ hiểu.
- **Tin cậy và chuỗi cung ứng**: chữ ký Authenticode, Apple, APK và JAR được kiểm tra ngoại tuyến; SBOM (CycloneDX, SPDX) với OSV, CISA KEV và EPSS.
- **Điều tra số và dữ liệu**: EVTX, registry, nhật ký kiểm toán, SQLite, Parquet, pcap với dấu vân tay TLS JA3 và JA4.
- **Khả năng tương tác**: nhập PDB và DWARF; xuất sang IDA, Ghidra, Binary Ninja, rizin và x64dbg.

## Giới hạn trung thực

Trình dịch ngược không thể trả lại mã nguồn gốc: tên và chú thích bị trình biên dịch xóa sẽ mất hẳn. Mọi giới hạn đã biết được liệt kê trong README tiếng Anh.

## Tìm hiểu thêm

- [README tiếng Anh (bản tham chiếu)](../../README.md) · [README tiếng Pháp](../../README.fr.md)
- [Trang web và video minh họa](https://isneoz1.github.io/revelix/)
- [Tất cả công cụ](../REFERENCE.md) · [MCP](../MCP.md) · [Đóng góp](../../CONTRIBUTING.md)

Nếu Revelix giúp bạn tiết kiệm thời gian, một ⭐ trên GitHub sẽ giúp người khác tìm thấy nó.

</div>
