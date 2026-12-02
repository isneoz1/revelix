<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

<p align="center">🌐 <a href="../../README.md">English</a> · <a href="../../README.fr.md">Français</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.de.md">Deutsch</a> · <a href="README.it.md">Italiano</a> · <a href="README.nl.md">Nederlands</a> · <a href="README.pl.md">Polski</a> · <a href="README.uk.md">Українська</a> · <a href="README.ru.md">Русский</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a> · <a href="README.fa.md">فارسی</a> · <a href="README.ur.md">اردو</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.bn.md">বাংলা</a> · <a href="README.ta.md">தமிழ்</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.vi.md">Tiếng Việt</a> · <a href="README.th.md">ไทย</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <b>Kiswahili</b></p>

<div>

# Revelix

**Jukwaa huria la uhandisi wa kinyume lililoundwa kwa ajili ya binadamu na mawakala wa AI.**

Rudisha nyuma (dekompaili), chunguza na eleza faili lolote la binari — msimbo asilia, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, programu dhibiti na zaidi ya miundo 300 ya faili — kwa injini moja, inayotolewa kama seva ya MCP, mstari wa amri na kiolesura cha wavuti. Kila kitu kinaendeshwa kwenye kompyuta yako.

Imeundwa na kutunzwa na [isneoz1](https://github.com/isneoz1) · bure na chanzo huria (MIT) · toleo 2.5.0 · 135 zana

> Ukurasa huu ni tafsiri iliyofanywa kwa msaada wa AI: README ya Kiingereza ndiyo marejeo, na masahihisho yanakaribishwa. Kiolesura na matokeo ya zana za Revelix yako kwa Kifaransa.

## Anza haraka

Inahitaji Node.js 22.18 au toleo jipya zaidi (Windows, Linux, macOS).

</div>

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # hukagua injini zote
node bin/revelix.mjs app.exe         # hufungua faili lolote: utambulisho, kinga, hatua zinazofuata
node bin/revelix.mjs ui              # kiolesura cha wavuti cha ndani
```

<div>

Amri ya jumla: `npm install -g github:isneoz1/revelix`

## Itumie pamoja na AI yako (MCP)

</div>

```sh
revelix setup                    # huonyesha usanidi wa kila mteja aliyegunduliwa
revelix setup claude --write     # huandika usanidi (nakala rudufu huhifadhiwa)
```

<div>

Inafanya kazi na Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline na LM Studio. Kisha uliza kwa maneno yako mwenyewe, kwa mfano: “Fungua APK hii na ueleze mbinu zake asilia zinafanya nini.”

## Inachofanya

- **Msimbo asilia**: PE, ELF, Mach-O na aina 180 za vichakataji; C bandia kutoka kwa dekompaila ya Ghidra iliyokusanywa kuwa WebAssembly, uigaji, Z3, kuweka viraka.
- **Msimbo unaosimamiwa na bytecode**: Rust, .NET (dekompaila ya C#), Java na Android (APK, DEX, JNI), iOS, Python 2.7–3.14, WebAssembly, Go, Lua, Erlang.
- **Programu zilizofungashwa**: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt (iliyodekompailiwa), AutoHotkey, PS2EXE; visakinishi vya Inno Setup na WiX Burn.
- **Programu dhibiti na mifumo ya faili**: UEFI na Secure Boot, ESP32, Cortex-M, squashfs, ext4, APFS, picha za Android — hutolewa kwa kujirudia.
- **Uwindaji wa vitisho**: YARA-X, viashiria vya uvamizi (STIX 2.1, MISP, Suricata), uwezo unaohusishwa na MITRE ATT&CK na `explain` kwa lugha rahisi.
- **Uaminifu na mnyororo wa ugavi**: saini za Authenticode, Apple, APK na JAR hukaguliwa bila mtandao; SBOM (CycloneDX, SPDX) pamoja na OSV, CISA KEV na EPSS.
- **Uchunguzi wa kidijitali na data**: EVTX, rejista, kumbukumbu za ukaguzi, SQLite, Parquet, pcap yenye alama za vidole za TLS za JA3 na JA4.
- **Ushirikiano**: huingiza PDB na DWARF; husafirisha kwenda IDA, Ghidra, Binary Ninja, rizin na x64dbg.

## Mipaka kwa uwazi

Dekompaila haiwezi kurudisha msimbo chanzo asilia: majina na maoni yaliyofutwa na kikusanyaji hupotea. Mipaka yote inayojulikana imeorodheshwa kwenye README ya Kiingereza.

## Jifunze zaidi

- [README ya Kiingereza (marejeo)](../../README.md) · [README ya Kifaransa](../../README.fr.md)
- [Tovuti na video ya maonyesho](https://isneoz1.github.io/revelix/)
- [Zana zote](../REFERENCE.md) · [MCP](../MCP.md) · [Changia](../../CONTRIBUTING.md)

Ikiwa Revelix inakuokolea muda, ⭐ kwenye GitHub inawasaidia wengine kuipata.

</div>
