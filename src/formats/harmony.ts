// HarmonyOS / OpenHarmony: Ark bytecode (.abc) and HAP packages.
import { Bin } from '../util/bin.ts';
import type { Archive } from '../archive/archive.ts';
import { parseJson5 } from '../util/json5.ts';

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
    for (let i = 0; i < n && i < 200_000; i++) { const c = this.b.u32(off + i * 4); if (c >= fo && c < fo + fs) continue; try { this.classes.push(this.#cls(c)); } catch (e: any) { if (this.warnings.length < 5) this.warnings.push(`class at 0x${c.toString(16)}: ${e.message}`); } }
  }
  #uleb(p: number): [number, number] { let v = 0, s = 0; for (;;) { const x = this.b.u8(p++); v += (x & 127) * 2 ** s; if (!(x & 128)) return [v, p]; s += 7; if (s > 63) throw new Error('integer too long'); } }
  /** String: UTF-16 length ×2 (bit 0: ASCII), then zero-terminated MUTF-8. */
  str(p: number): string { if (p <= 0 || p >= this.d.length) return ''; const [, q] = this.#uleb(p); let e = q; while (e < this.d.length && this.d[e]) e++; return Buffer.from(this.d.buffer, this.d.byteOffset + q, e - q).toString('utf8'); }
  #afterStr(p: number): number { const [, q] = this.#uleb(p); let e = q; while (e < this.d.length && this.d[e]) e++; return e + 1; }
  #cls(c: number): AbcClass {
    const b = this.b, desc = (s: string) => (/^L.*;$/.test(s) ? s.slice(1, -1).replace(/\//g, '.') : s), r: AbcClass = { name: desc(this.str(c)), access: 0, fields: [], methods: [], off: c };
    let p = this.#afterStr(c), nf: number, nm: number;
    const sup = b.u32(p); p += 4;
    if (sup && sup < this.d.length) { const s = this.str(sup); if (/^L.*;$/.test(s)) r.super = desc(s); }
    [r.access, p] = this.#uleb(p); [nf, p] = this.#uleb(p); [nm, p] = this.#uleb(p);
    if (nf > 65535 || nm > 65535) throw new Error('invalid number of members');
    for (;;) { const t = b.u8(p++); if (t === 0) break; if (t === 1) { let n; [n, p] = this.#uleb(p); p += n * 2; } else if (t === 2) p++; else if (t === 7) { r.source = this.str(b.u32(p)); p += 4; } else if (t < 10) p += 4; else throw new Error(`tag ${t}`); }
    for (let i = 0; i < nf; i++) { const nm2 = this.str(b.u32(p + 4)); p += 8; [, p] = this.#uleb(p); for (;;) { const t = b.u8(p++); if (t === 0) break; if (t === 1) { [, p] = this.#uleb(p); } else p += 4; } r.fields.push(nm2); }
    for (let i = 0; i < nm; i++) {
      const m: AbcMethod = { name: this.str(b.u32(p + 4)), access: 0 }; p += 8; [m.access, p] = this.#uleb(p);
      for (;;) { const t = b.u8(p++); if (t === 0) break; if (t === 1) { const co = b.u32(p); p += 4; try { let q = co, v: number, a: number, s: number, tr: number; [v, q] = this.#uleb(q); [a, q] = this.#uleb(q); [s, q] = this.#uleb(q); [tr, q] = this.#uleb(q); m.code = { vregs: v, args: a, size: s, tries: tr, off: q }; } catch { /* unreadable code */ } } else if (t === 2) p++; else p += 4; }
      r.methods.push(m);
    }
    return r;
  }
  strings(): string[] { const out = new Set<string>(); for (const m of Buffer.from(this.d.buffer, this.d.byteOffset, this.d.length).toString('latin1').matchAll(/[\x20-\x7e]{5,}/g)) out.add(m[0]); return [...out]; }
}
/** HAR: library published on ohpm (JavaScript or ArkTS sources, Ark bytecode, native libraries, declarations). */
export function harInfo(a: Archive, p: any, mod: any): any {
  const files = a.entries.filter((e) => !e.dir && !e.path.endsWith('/')), of = (re: RegExp) => files.filter((e) => re.test(e.path)), short = (s: string) => s.replace(/^package\//, ''), m = mod?.module, who = p.author && typeof p.author === 'object' ? [p.author.name, p.author.email, p.author.url].filter(Boolean).join(' · ') : p.author, abc = of(/\.abc$/), src = of(/(?<!\.d)\.(ets|ts|js|mjs|cjs)$/);
  const deps = (d: any) => Object.entries(d ?? {}).map(([k, v]) => `${k} ${v}`);
  return {
    format: 'HarmonyOS library (HAR)', package: p.name, version: p.version, description: p.description, author: who, license: p.license, repository: p.repository, homepage: p.homepage, keywords: p.keywords?.length ? p.keywords.join(', ') : undefined, entry: p.main, types: p.types,
    sdk: p.compatibleSdkVersion !== undefined ? `${p.compatibleSdkType ?? 'SDK'} ${p.compatibleSdkVersion}${p.compatibleSdkVersionStage ? ` (${p.compatibleSdkVersionStage})` : ''}` : undefined, obfuscated: p.obfuscated, bytecode_only: p.metadata?.byteCodeHar, debug: p.metadata?.debug,
    module: m?.name, type: m?.type, device_types: m?.deviceTypes?.join(', '), permissions: (m?.requestPermissions ?? []).map((x: any) => x.name), dependencies: deps(p.dependencies), dev_dependencies: deps(p.devDependencies),
    libraries: of(/\.so(\.\d+)*$/).map((e) => `${short(e.path)} (${e.size})`), bytecode: abc.map((e) => `${short(e.path)} (${e.size})`), sources: src.length, declarations: of(/\.d\.(ets|ts)$/).length, signature: a.entries.some((e) => e.path.startsWith('.CodeSignature/')), files: files.length,
  };
}
/** HAP / HSP / APP package. */
export function hapInfo(a: Archive): any {
  const j = (re: RegExp) => { const e = a.entries.find((x) => re.test(x.path)); try { return e ? parseJson5(e.read().toString('utf8')) : undefined; } catch { return undefined; } }, lib = j(/(^|\/)oh-package\.json5?$/); if (lib && !a.entries.some((e) => /(^|\/)pack\.info$/.test(e.path))) return harInfo(a, lib, j(/(^|\/)module\.json5?$/)); const m = j(/(^|\/)module\.json$/), c = j(/(^|\/)config\.json$/), pk = j(/(^|\/)pack\.info$/), mod = m?.module ?? c?.module;
  return { package: m?.app?.bundleName ?? c?.app?.bundleName ?? pk?.summary?.app?.bundleName, version: m?.app?.versionName ?? c?.app?.version?.name, api: { min: m?.app?.minAPIVersion ?? c?.app?.apiVersion?.compatible, target: m?.app?.targetAPIVersion ?? c?.app?.apiVersion?.target }, module: mod?.name, type: mod?.type ?? mod?.distro?.moduleType, main: mod?.mainElement ?? mod?.mainAbility, abilities: (mod?.abilities ?? []).map((x: any) => ({ name: x.name, exported: x.exported ?? x.visible, entry: x.srcEntry ?? x.srcEntrance, actions: (x.skills ?? []).flatMap((s: any) => s.actions ?? []), links: (x.skills ?? []).flatMap((s: any) => s.uris ?? []) })), extensions: (mod?.extensionAbilities ?? []).map((x: any) => ({ name: x.name, type: x.type, exported: x.exported })), permissions: (mod?.requestPermissions ?? mod?.reqPermissions ?? []).map((x: any) => x.name), debuggable: m?.app?.debug, libraries: a.entries.filter((e) => /\.so$/.test(e.path)).map((e) => e.path), bytecode: a.entries.filter((e) => /\.abc$/.test(e.path)).map((e) => `${e.path} (${e.size})`), signature: a.entries.some((e) => e.path.includes('hapSign') || e.path.endsWith('.p7b')), files: a.entries.length };
}
