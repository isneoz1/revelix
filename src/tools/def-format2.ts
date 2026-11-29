// Formats spécialisés : GPU, signaux logiques, ressources Apple, HarmonyOS, comparaison d'images et de captures HAR.
import { existsSync, readFileSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { spirvSource } from '../formats/spvglsl.ts';
import { dxbcAsm } from '../formats/dxbcasm.ts';
import { findBitcode, LlvmModule } from '../managed/llvmbc.ts';
import { TARGET } from './def-session.ts';
import { openArchive } from '../archive/archive.ts';
import { gpuInspect, spirv, isSpirv , isDxbc } from '../formats/gpu.ts';
import { DECODERS, readCapture, channel, stats, uart, modbus, midi, lin, dmx, i2c, i2cTransfers, spi, spiTransfers, spiFlash, sdSpi, oneWire, jtag, swd, can, dht, irNec, irRc5, ps2, mdio, i2s, pwm, ws2812, parallel, usb, type Ev } from '../formats/signal.ts';
import { isNibArchive, nibSummary, nibObjects, nibKeyed, isBom, assetsCar } from '../formats/apple2.ts';
import { isAbc, Abc, hapInfo } from '../formats/harmony.ts';
import { readPng, writePng, compareImages } from '../formats/image.ts';
import { parsePlistAny } from '../util/files.ts';
import { writeNew } from '../util/write.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
const PAGE = { offset: t.int('décalage', { def: 0, min: 0 }), limit: t.int('nombre', { def: 200, min: 1, max: 200_000 }) };
const wrap = <T>(f: () => T, what = ''): T => { try { return f(); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(`${what ? what + ' : ' : ''}${e.message}`); } };
const hexDump = (ev: Ev[]) => Buffer.from(ev.filter((e) => e.byte !== undefined).map((e) => e.byte! & 255));
function outPng(c: any, p: string, b: Buffer): string { c.session.need('write', 'l’image des différences'); const f = c.session.path(p); if (existsSync(f)) throw new InputError(`« ${f} » existe déjà.`); writeNew(f, b); return f; }
const abc = (x: Target): Abc => x.slot('abc', () => new Abc(x.data));

export const format2Tools: Tool[] = [
  { name: 'gpu', group: 'format', title: 'Code GPU', desc: 'SPIR-V (désassemblage, GLSL reconstitué, entrées, ressources), DXBC/DXIL (assembleur SM4/SM5, code LLVM), bibliothèques Metal, CUDA (fatbin, cubin, PTX), AMD HSA ; cherche aussi ces contenus dans un binaire.', input: { target: TARGET, view: t.oneOf(['overview', 'code', 'source'], 'vue : code = désassemblage, source = GLSL reconstitué (SPIR-V) ou code LLVM (DXIL, Metal)', { def: 'overview' }), name: t.str('point d’entrée (source)'), at: t.int('décalage d’un contenu intégré') },
    run: (a, c) => {
      const x = c.target();
      let d: Uint8Array = a.at !== undefined ? x.data.subarray(a.at) : x.data;
      if (a.at !== undefined && d[0] === 3 && d[1] === 2) { // SPIR-V intégré : longueur déduite des instructions
        const dv = new DataView(d.buffer, d.byteOffset, d.length); let p = 20; while (p + 4 <= d.length) { const w = dv.getUint32(p, true), n = w >>> 16; if (!n || n > 4096 || (w & 0xffff) > 8000) break; p += n * 4; } d = d.subarray(0, p);
      }
      const g = gpuInspect(d);
      if (!g) throw new InputError('Aucun code GPU reconnu.');
      if (a.view !== 'overview') {
        if (isSpirv(d)) return { text: a.view === 'code' ? spirv(d).text : wrap(() => spirvSource(d, { entry: a.name }), 'SPIR-V illisible') };
        const bd = Buffer.from(d.buffer, d.byteOffset, d.length);
        if (isDxbc(d) && a.view === 'code') { const z = dxbcAsm(bd); if (z) return { text: z }; }
        const l = findBitcode(bd);
        if (l.length) { const out: string[] = []; for (const m of l.slice(0, 200)) { try { out.push(`; ${m.name}\n${new LlvmModule(m.data).text()}`); } catch (e: any) { out.push(`; ${m.name} : ${e.message}`); } } return { text: out.join('\n\n') }; }
        throw new InputError('Code lisible : SPIR-V, DXBC (SM4/SM5), DXIL ou bibliothèque Metal attendu.');
      }
      return { data: g.info };
    } },
  { name: 'signal', group: 'network', title: 'Signaux logiques', desc: 'Capture d’analyseur logique (sigrok .sr, VCD, CSV, brut) : voies, débits, et décodage UART, Modbus, MIDI, LIN, DMX512, I²C, SPI, flash SPI, carte SD, 1-Wire, JTAG, SWD, CAN, DHT, infrarouge NEC/RC-5, PS/2, MDIO, I²S, PWM, WS2812, bus parallèle, USB.', input: { target: TARGET, decoder: t.oneOf(['none', 'list', ...Object.keys(DECODERS)], 'protocole', { def: 'none' }), rate: t.num('échantillons par seconde (capture brute ou sans fréquence)'), channels: t.int('voies (capture brute)', { def: 8 }), rx: t.str('voie unique (UART, CAN, 1-Wire, DHT, infrarouge, PWM…)'), baud: t.int('débit (sinon deviné)'), data_baud: t.int('CAN FD : débit des données'), bits: t.int('bits par mot'), parity: t.oneOf(['auto', 'none', 'even', 'odd'], 'parité', { def: 'auto' }), invert: t.bool('signal inversé (sinon deviné)'), scl: t.str('I²C : horloge'), sda: t.str('I²C : données'), clk: t.str('horloge (SPI, SWD, PS/2, MDIO, I²S, parallèle)'), mosi: t.str('SPI : MOSI'), miso: t.str('SPI : MISO'), cs: t.str('SPI : sélection'), mode: t.int('SPI : mode 0 à 3', { def: 0, min: 0, max: 3 }), lsb: t.bool('SPI : bit de poids faible d’abord', { def: false }), cs_high: t.bool('SPI : sélection active à l’état haut', { def: false }), tck: t.str('JTAG'), tms: t.str('JTAG'), tdi: t.str('JTAG'), tdo: t.str('JTAG'), data: t.str('données (SWD, PS/2, MDIO, I²S)'), ws: t.str('I²S : choix de voie'), lines: t.strs('bus parallèle : voies, bit 0 d’abord'), dp: t.str('USB D+'), dm: t.str('USB D-'), speed: t.oneOf(['auto', 'low', 'full'], 'USB', { def: 'auto' }), transfers: t.bool('I²C, SPI : regrouper par échange', { def: true }), out: t.str('écrit les octets décodés (ou le contenu lu de la flash) dans un nouveau fichier'), ...PAGE },
    run: (a, c) => {
      if (a.decoder === 'list') return { data: Object.entries(DECODERS).map(([k, v]) => ({ protocole: k, voies: v })) };
      const x = c.target();
      const cap = wrap(() => readCapture(x.data, { rate: a.rate, channels: a.channels }), 'Capture illisible');
      const opt = (q: string | undefined) => (q === undefined ? undefined : wrap(() => channel(cap, q))), ch = (n: string): number => { const v = opt((a as any)[n]); if (v === undefined) throw new InputError(`Indiquez la voie « ${n} » (présentes : ${cap.names.join(', ')}).`); return v; };
      const head = { format: cap.format, echantillons: cap.data.length, frequence_Hz: Math.round(cap.rate), duree_s: +(cap.data.length / cap.rate).toPrecision(6) };
      if (a.decoder === 'none') return { data: { ...head, voies: stats(cap) }, next: ['signal decoder=list'] };
      let ev: Ev[] = [], extra: any = {}, bytes: Buffer | null = null;
      const UA = () => { const u = uart(cap, ch('rx'), { baud: a.baud, bits: a.bits, parity: a.parity as any, invert: a.invert }); extra = { debit: u.baud, reglage: `${u.bits}${u.parity === 'none' ? 'N' : u.parity === 'even' ? 'E' : 'O'}1${u.invert ? ' inversé' : ''}`, erreurs: u.errors }; return u; };
      const SP = () => spi(cap, { clk: ch('clk'), mosi: opt(a.mosi), miso: opt(a.miso), cs: opt(a.cs), mode: a.mode, bits: a.bits, lsb: a.lsb, csHigh: a.cs_high });
      wrap(() => {
        switch (a.decoder) {
          case 'uart': { const u = UA(); ev = u.events; bytes = hexDump(ev); extra.texte = bytes.toString('latin1').replace(/[^\x20-\x7e\n\t]/g, '.').slice(0, 4000); break; }
          case 'modbus': ev = modbus(UA()); break;
          case 'midi': a.baud ??= 31250; ev = midi(UA()); break;
          case 'lin': ev = lin(UA()); break;
          case 'dmx512': a.baud ??= 250000; a.bits ??= 8; ev = dmx(UA()); break;
          case 'i2c': { const e = i2c(cap, ch('scl'), ch('sda')); extra.adresses = [...new Set(e.filter((q) => q.kind?.startsWith('addr')).map((q) => `0x${q.miso!.toString(16).padStart(2, '0')}${q.kind![5] === '-' ? ' (sans réponse)' : ''}`))]; bytes = hexDump(e); ev = a.transfers ? i2cTransfers(e) : e; break; }
          case 'spi': { const e = SP(); bytes = hexDump(e); ev = a.transfers && a.cs !== undefined ? spiTransfers(e).map((q) => ({ t: q.t, text: `${a.mosi !== undefined ? `MOSI ${Buffer.from(q.mosi.slice(0, 64)).toString('hex')} ` : ''}${a.miso !== undefined ? `MISO ${Buffer.from(q.miso.slice(0, 64)).toString('hex')}` : ''}${q.mosi.length > 64 ? `… (${q.mosi.length} mots)` : ''}`.trim() })) : e; break; }
          case 'spiflash': { const r = spiFlash(SP()); ev = r.events; if (r.image.size) { const ks = [...r.image.keys()], lo = ks.reduce((p, q) => Math.min(p, q)), hi = ks.reduce((p, q) => Math.max(p, q)); extra.contenu_lu = `${r.image.size} octets entre 0x${lo.toString(16)} et 0x${hi.toString(16)}`; if (hi - lo < 64 << 20) { bytes = Buffer.alloc(hi - lo + 1, 0xff); for (const [k, v] of r.image) bytes[k - lo] = v; } } break; }
          case 'sdcard': ev = sdSpi(SP()); break;
          case 'onewire': ev = oneWire(cap, ch('rx')); bytes = hexDump(ev); break;
          case 'jtag': ev = jtag(cap, { tck: ch('tck'), tms: ch('tms'), tdi: opt(a.tdi), tdo: opt(a.tdo) }); break;
          case 'swd': ev = swd(cap, ch('clk'), ch('data')); break;
          case 'can': { const r = can(cap, ch('rx'), { baud: a.baud, dataBaud: a.data_baud }); ev = r.events; extra.debit = r.baud; break; }
          case 'dht': ev = dht(cap, ch('rx')); break;
          case 'ir_nec': ev = irNec(cap, ch('rx')); break;
          case 'ir_rc5': ev = irRc5(cap, ch('rx')); break;
          case 'ps2': ev = ps2(cap, ch('clk'), ch('data')); bytes = hexDump(ev); break;
          case 'mdio': ev = mdio(cap, ch('clk'), ch('data')); break;
          case 'i2s': ev = i2s(cap, ch('clk'), ch('ws'), ch('data')); break;
          case 'pwm': ev = pwm(cap, ch('rx')); break;
          case 'ws2812': ev = ws2812(cap, ch('rx')); break;
          case 'parallel': if (!a.lines?.length) throw new InputError('Indiquez « lines ».'); ev = parallel(cap, ch('clk'), a.lines.map((l: string) => channel(cap, l))); bytes = hexDump(ev); break;
          case 'usb': ev = usb(cap, ch('dp'), ch('dm'), a.speed === 'auto' ? undefined : (a.speed as any)); break;
        }
      });
      if (a.out) { if (!bytes) throw new InputError('Ce décodeur ne produit pas d’octets.'); c.session.need('write', 'les octets décodés'); const f = c.session.path(a.out); if (existsSync(f)) throw new InputError(`« ${f} » existe déjà.`); writeNew(f, bytes); extra.fichier = f; }
      return { data: { ...head, ...extra, evenements: ev.length, liste: ev.slice(a.offset, a.offset + a.limit).map((e) => `${(e.t * 1000).toFixed(4)} ms  ${e.text}`) }, limits: ev.length > a.offset + a.limit ? [`${ev.length} événements`] : [] };
    } },
  { name: 'apple_resources', group: 'mobile', title: 'Ressources Apple', desc: 'NIB compilé (arbre des vues, textes, connexions, classes) et catalogue Assets.car (images, couleurs, tailles, appareils) ; liste de fichiers BOM.', input: { target: TARGET, view: t.oneOf(['overview', 'objects'], 'vue', { def: 'overview' }), filter: t.str('regex sur le nom'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), d = x.data, f = rx(a.filter);
      if (isNibArchive(d)) { if (a.view === 'objects') { const l = nibObjects(d).filter((o) => !f || f.test(o.classe)); return { data: l.slice(a.offset, a.offset + a.limit), limits: l.length > a.limit ? [`${l.length} objets`] : [] }; } return { data: nibSummary(d) }; }
      if (isBom(d)) { const r = assetsCar(d); if (r.images) { const l = r.images.filter((i: any) => !f || f.test(i.nom ?? '')); r.images = l.slice(a.offset, a.offset + a.limit); r.total = l.length; } else if (r.fichiers) r.fichiers = r.fichiers.filter((s: string) => !f || f.test(s)).slice(a.offset, a.offset + a.limit); return { data: r }; }
      if (d.toString('latin1', 0, 6) === 'bplist') { const p = parsePlistAny(d); if (!Array.isArray(p?.$objects)) throw new InputError('Plist binaire sans archive à clés : utilisez decode.'); return { data: nibKeyed(p), next: ['decode'] }; }
      throw new InputError('NIB compilé ou Assets.car attendu.');
    } },
  { name: 'harmony', group: 'mobile', title: 'HarmonyOS', desc: 'Paquet HAP/HSP (module, abilités, permissions, bibliothèques) et bytecode Ark .abc (classes, méthodes, champs, chaînes).', input: { target: TARGET, view: t.oneOf(['overview', 'classes', 'class', 'strings', 'open'], 'vue', { def: 'overview' }), name: t.str('classe, ou .abc à ouvrir'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), f = rx(a.filter);
      if (!isAbc(x.data)) {
        const ar = openArchive(x.data, x.ident.type === 'hap' ? 'zip' : x.ident.type, x.name);
        if (!ar || !ar.entries.some((e) => /module\.json$|config\.json$|\.abc$|\.hap$/.test(e.path))) throw new InputError('Paquet HAP ou fichier .abc attendu.');
        if (a.view === 'open') { const e = ar.entries.find((q) => (a.name ? q.path.includes(a.name) : /\.abc$/.test(q.path))); if (!e) throw new InputError('Aucun .abc correspondant.'); const y = c.session.add(`${x.path}/${e.path}`, e.read(), {}, true); return { data: { id: y.id, nom: y.name }, next: ['harmony view=classes'] }; }
        return { data: { ...hapInfo(ar), paquets: ar.entries.filter((e) => /\.(hap|hsp)$/.test(e.path)).map((e) => e.path) }, next: ['harmony view=open'] };
      }
      const z = abc(x), cls = z.classes.filter((k) => !f || f.test(k.name));
      if (a.view === 'classes') return { data: cls.slice(a.offset, a.offset + a.limit).map((k) => ({ classe: k.name, methodes: k.methods.length, champs: k.fields.length, source: k.source })), limits: cls.length > a.limit ? [`${cls.length} classes`] : [] };
      if (a.view === 'class') { const k = z.classes.find((q) => q.name === a.name) ?? z.classes.find((q) => q.name.includes(a.name ?? '\0')); if (!k) throw new InputError(`Classe introuvable : ${a.name}`); return { data: { classe: k.name, parente: k.super, source: k.source, champs: k.fields, methodes: k.methods.map((m) => ({ nom: m.name, ...(m.code ? { octets: m.code.size, registres: m.code.vregs, arguments: m.code.args, position: '0x' + m.code.off.toString(16) } : {}) })) } }; }
      if (a.view === 'strings') { const l = z.strings().filter((s) => !f || f.test(s)); return { data: l.slice(a.offset, a.offset + a.limit), limits: l.length > a.limit ? [`${l.length} chaînes`] : [] }; }
      return { data: { format: 'Ark bytecode', version: z.version, taille: z.size, classes: z.classes.length, methodes: z.classes.reduce((n, k) => n + k.methods.length, 0) }, limits: z.warnings };
    } },
  { name: 'image_diff', group: 'diff', title: 'Comparer deux images', desc: 'Compare deux captures PNG pixel à pixel : proportion modifiée, zones, et image des différences (out).', input: { target: TARGET, other: t.req('seconde image PNG'), tolerance: t.int('écart toléré par canal', { def: 8, min: 0, max: 255 }), out: t.str('fichier PNG à écrire (ne doit pas exister)') },
    run: (a, c) => { const x = c.target(); let r; try { r = compareImages(readPng(x.data), readPng(readFileSync(c.session.path(a.other))), a.tolerance); } catch (e: any) { throw new InputError(e.message); } const png = writePng(r.diff); return { data: { dimensions: r.sizes, pixels_differents: r.pixels, pourcentage: r.percent, zones: r.regions.slice(0, 30), ...(a.out ? { fichier: outPng(c, a.out, png) } : {}) }, ...(png.length < 4e6 ? { image: { mime: 'image/png', data: png.toString('base64') } } : {}) }; } },
  { name: 'har_diff', group: 'diff', title: 'Comparer deux captures web', desc: 'Compare deux captures HAR : requêtes ajoutées, disparues, statuts, tailles et en-têtes de réponse modifiés.', input: { target: TARGET, other: t.req('seconde capture HAR'), limit: t.int('nombre', { def: 100 }) },
    run: (a, c) => {
      const x = c.target(), load = (b: Buffer) => { try { const j = JSON.parse(b.toString('utf8')), m = new Map<string, any>(); for (const e of j.log.entries) { let u = e.request.url; try { const q = new URL(u); u = q.origin + q.pathname.replace(/\/\d{3,}(?=\/|$)/g, '/{n}').replace(/[0-9a-f]{16,}/gi, '{id}'); } catch { /* URL libre */ } const k = `${e.request.method} ${u}`; if (!m.has(k)) m.set(k, { n: 0, st: new Set(), size: 0, h: {} as any }); const r = m.get(k); r.n++; r.st.add(e.response.status); r.size = e.response.content?.size ?? 0; for (const q of e.response.headers ?? []) r.h[q.name.toLowerCase()] = q.value; } return m; } catch { throw new InputError('Capture HAR illisible.'); } };
      const A = load(x.data), B = load(readFileSync(c.session.path(a.other))), add: any[] = [], del: any[] = [], chg: any[] = [];
      for (const [k, v] of B) if (!A.has(k)) add.push({ requete: k, statuts: [...v.st].join(', ') });
      for (const [k, v] of A) { const w = B.get(k); if (!w) { del.push({ requete: k, statuts: [...v.st].join(', ') }); continue; } const d: string[] = []; if ([...v.st].join() !== [...w.st].join()) d.push(`statut ${[...v.st].join('/')} → ${[...w.st].join('/')}`); if (v.n !== w.n) d.push(`${v.n} → ${w.n} appels`); if (Math.abs(v.size - w.size) > Math.max(64, v.size * 0.1)) d.push(`taille ${v.size} → ${w.size}`); for (const h of ['content-type', 'content-security-policy', 'access-control-allow-origin', 'strict-transport-security', 'set-cookie', 'server']) if ((v.h[h] ?? '') !== (w.h[h] ?? '') && h !== 'set-cookie') d.push(`${h} : ${String(v.h[h] ?? 'absent').slice(0, 60)} → ${String(w.h[h] ?? 'absent').slice(0, 60)}`); if (d.length) chg.push({ requete: k, changements: d }); }
      return { data: { ajoutees: add.slice(0, a.limit), disparues: del.slice(0, a.limit), modifiees: chg.slice(0, a.limit), communes: [...A.keys()].filter((k) => B.has(k)).length } };
    } },
];
