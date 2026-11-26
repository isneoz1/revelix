// HarmonyOS / OpenHarmony : bytecode Ark (.abc) et paquets HAP.
import { Bin } from '../util/bin.ts';
import type { Archive } from '../archive/archive.ts';

export const isAbc = (b: Uint8Array) => b.length > 60 && Buffer.from(b.buffer, b.byteOffset, 8).toString('latin1') === 'PANDA\0\0\0';
export interface AbcMethod { name: string; access: number; code?: { vregs: number; args: number; size: number; tries: number; off: number } }
export interface AbcClass { name: string; super?: string; access: number; fields: string[]; methods: AbcMethod[]; off: number; source?: string }
export class Abc {
  readonly b: Bin; readonly d: Uint8Array; version: string; size: number; classes: AbcClass[] = []; warnings: string[] = [];
  constructor(d: Uint8Array) {
    this.d = d; this.b = new Bin(d);
    this.version = [12, 13, 14, 15].map((o) => d[o]).join('.');
    this.size = this.b.u32(16);
    const n = this.b.u32(28), off = this.b.u32(32), fo = this.b.u32(20), fs = this.b.u32(24);
    for (let i = 0; i < n && i < 200_000; i++) { const c = this.b.u32(off + i * 4); if (c >= fo && c < fo + fs) continue; try { this.classes.push(this.#cls(c)); } catch (e: any) { if (this.warnings.length < 5) this.warnings.push(`classe à 0x${c.toString(16)} : ${e.message}`); } }
  }
  #uleb(p: number): [number, number] { let v = 0, s = 0; for (;;) { const x = this.b.u8(p++); v += (x & 127) * 2 ** s; if (!(x & 128)) return [v, p]; s += 7; if (s > 63) throw new Error('entier trop long'); } }
  /** Chaîne : longueur UTF-16 ×2 (bit 0 : ASCII), puis MUTF-8 terminé par zéro. */
  str(p: number): string { if (p <= 0 || p >= this.d.length) return ''; const [, q] = this.#uleb(p); let e = q; while (e < this.d.length && this.d[e]) e++; return Buffer.from(this.d.buffer, this.d.byteOffset + q, e - q).toString('utf8'); }
  #afterStr(p: number): number { const [, q] = this.#uleb(p); let e = q; while (e < this.d.length && this.d[e]) e++; return e + 1; }
  #cls(c: number): AbcClass {
    const b = this.b, desc = (s: string) => (/^L.*;$/.test(s) ? s.slice(1, -1).replace(/\//g, '.') : s), r: AbcClass = { name: desc(this.str(c)), access: 0, fields: [], methods: [], off: c };
    let p = this.#afterStr(c), nf: number, nm: number;
    const sup = b.u32(p); p += 4;
    if (sup && sup < this.d.length) { const s = this.str(sup); if (/^L.*;$/.test(s)) r.super = desc(s); }
    [r.access, p] = this.#uleb(p); [nf, p] = this.#uleb(p); [nm, p] = this.#uleb(p);
    if (nf > 65535 || nm > 65535) throw new Error('nombre de membres invalide');
    for (;;) { const t = b.u8(p++); if (t === 0) break; if (t === 1) { let n; [n, p] = this.#uleb(p); p += n * 2; } else if (t === 2) p++; else if (t === 7) { r.source = this.str(b.u32(p)); p += 4; } else if (t < 10) p += 4; else throw new Error(`étiquette ${t}`); }
    for (let i = 0; i < nf; i++) { const nm2 = this.str(b.u32(p + 4)); p += 8; [, p] = this.#uleb(p); for (;;) { const t = b.u8(p++); if (t === 0) break; if (t === 1) { [, p] = this.#uleb(p); } else p += 4; } r.fields.push(nm2); }
    for (let i = 0; i < nm; i++) {
      const m: AbcMethod = { name: this.str(b.u32(p + 4)), access: 0 }; p += 8; [m.access, p] = this.#uleb(p);
      for (;;) { const t = b.u8(p++); if (t === 0) break; if (t === 1) { const co = b.u32(p); p += 4; try { let q = co, v: number, a: number, s: number, tr: number; [v, q] = this.#uleb(q); [a, q] = this.#uleb(q); [s, q] = this.#uleb(q); [tr, q] = this.#uleb(q); m.code = { vregs: v, args: a, size: s, tries: tr, off: q }; } catch { /* code illisible */ } } else if (t === 2) p++; else p += 4; }
      r.methods.push(m);
    }
    return r;
  }
  strings(): string[] { const out = new Set<string>(); for (const m of Buffer.from(this.d.buffer, this.d.byteOffset, this.d.length).toString('latin1').matchAll(/[\x20-\x7e]{5,}/g)) out.add(m[0]); return [...out]; }
}
/** Paquet HAP / HSP / APP. */
export function hapInfo(a: Archive): any {
  const j = (re: RegExp) => { const e = a.entries.find((x) => re.test(x.path)); try { return e ? JSON.parse(e.read().toString('utf8')) : undefined; } catch { return undefined; } }, m = j(/(^|\/)module\.json$/), c = j(/(^|\/)config\.json$/), pk = j(/(^|\/)pack\.info$/), mod = m?.module ?? c?.module;
  return { paquet: m?.app?.bundleName ?? c?.app?.bundleName ?? pk?.summary?.app?.bundleName, version: m?.app?.versionName ?? c?.app?.version?.name, api: { min: m?.app?.minAPIVersion ?? c?.app?.apiVersion?.compatible, cible: m?.app?.targetAPIVersion ?? c?.app?.apiVersion?.target }, module: mod?.name, type: mod?.type ?? mod?.distro?.moduleType, principal: mod?.mainElement ?? mod?.mainAbility, abilites: (mod?.abilities ?? []).map((x: any) => ({ nom: x.name, exportee: x.exported ?? x.visible, entree: x.srcEntry ?? x.srcEntrance, actions: (x.skills ?? []).flatMap((s: any) => s.actions ?? []), liens: (x.skills ?? []).flatMap((s: any) => s.uris ?? []) })), extensions: (mod?.extensionAbilities ?? []).map((x: any) => ({ nom: x.name, type: x.type, exportee: x.exported })), permissions: (mod?.requestPermissions ?? mod?.reqPermissions ?? []).map((x: any) => x.name), debogable: m?.app?.debug, bibliotheques: a.entries.filter((e) => /\.so$/.test(e.path)).map((e) => e.path), bytecode: a.entries.filter((e) => /\.abc$/.test(e.path)).map((e) => `${e.path} (${e.size})`), signature: a.entries.some((e) => /hapSign|\.p7b$/.test(e.path)), fichiers: a.entries.length };
}
