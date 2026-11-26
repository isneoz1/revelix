// Unity IL2CPP : métadonnées (global-metadata.dat) et rattachement aux fonctions natives.
import type { Program } from '../native/program.ts';

interface Td { name: string; ns: string; full: string; flags: number; fieldStart: number; methodStart: number; propStart: number; methodCount: number; fieldCount: number; token: number; declaring: number; parent: number; image: number; byval: number }
interface Md { name: string; type: number; ret: number; paramStart: number; paramCount: number; token: number; flags: number }
export class Il2Cpp {
  readonly b: Buffer; version = 0; sub = ''; types: Td[] = []; methods: Md[] = []; fields: { name: string; type: number; token: number }[] = []; params: { name: string; type: number }[] = []; images: { name: string; typeStart: number; typeCount: number; token: number }[] = []; literals: string[] = []; warnings: string[] = []; #str = 0; #strEnd = 0;
  constructor(b: Buffer) {
    this.b = b;
    if (b.readUInt32LE(0) !== 0xfab11baf) throw new Error('Métadonnées IL2CPP attendues');
    const v = (this.version = b.readInt32LE(4));
    if (v < 16 || v > 110) throw new Error(`Version IL2CPP ${v} invalide`);
    const pair = (i: number) => ({ off: b.readUInt32LE(8 + i * 8), size: b.readUInt32LE(12 + i * 8) });
    // À partir de la v38, chaque section porte aussi un nombre d'éléments (12 octets)
    const tri = v >= 38, sec = (i: number) => (tri ? { off: b.readUInt32LE(8 + i * 12), size: b.readUInt32LE(12 + i * 12), count: b.readUInt32LE(16 + i * 12) } : { ...pair(i), count: 0 });
    const lit = sec(0), litData = sec(1), str = sec(2), meth = sec(5), par = sec(10), fld = sec(11), tdef = sec(19);
    this.#str = str.off; this.#strEnd = str.off + str.size;
    // Littéraux : {longueur, décalage} ; à partir de la v35, seulement le décalage
    const ls = v >= 35 ? 4 : 8;
    for (let i = 0; (i + 1) * ls <= lit.size && i < 2_000_000; i++) { const p = lit.off + i * ls; let o: number, n: number; if (ls === 8) { n = b.readUInt32LE(p); o = b.readUInt32LE(p + 4); } else { o = b.readUInt32LE(p); n = (i + 2) * 4 <= lit.size ? b.readUInt32LE(p + 4) - o : 0; } if (o + n <= litData.size && n >= 0) this.literals.push(b.toString('utf8', litData.off + o, litData.off + o + n)); }
    const ok = (nm: number) => nm < str.size && this.name(nm).length > 0 && /^[\x20-\x7e -￿]+$/.test(this.name(nm));
    const guess = (s: { off: number; size: number; count: number }, sizes: number[], nameAt = 0): number => { if (s.count) return s.size / s.count; let best = sizes[0], bs = -1; for (const z of sizes) { if (s.size % z) continue; const n = Math.min(400, s.size / z); let sc = 0; for (let i = 0; i < n; i++) if (ok(b.readUInt32LE(s.off + i * z + nameAt))) sc++; const r = sc / Math.max(1, n); if (r > bs + 0.02) { bs = r; best = z; } } return best; };
    const tsz = guess(tdef, v >= 27 ? [88, 92, 84, 80] : [92, 100, 104, 88, 120, 112]);
    const msz = guess(meth, v >= 31 ? [36, 32, 34, 28] : v >= 27 ? [32, 36] : [32, 52, 56, 48]);
    const fsz = guess(fld, [12, 16, 10, 8]), psz = guess(par, [12, 16, 10, 8]);
    this.sub = `type ${tsz} o, méthode ${msz} o, champ ${fsz} o`;
    const pre27 = tsz === 92, t100 = tsz === 100, t104 = tsz === 104;
    // Champs de TypeDefinition avant « flags »
    const lead = t104 ? { decl: 5, parent: 6, flags: 11, byval: 3 } : t100 ? { decl: 4, parent: 5, flags: 10, byval: 2 } : pre27 ? { decl: 4, parent: 5, flags: 8, byval: 2 } : { decl: 3, parent: 4, flags: 7, byval: 2 };
    for (let i = 0; (i + 1) * tsz <= tdef.size; i++) {
      const p = tdef.off + i * tsz, u = (k: number) => b.readUInt32LE(p + k * 4), s = lead.flags + 1, c = p + (s + 8) * 4;
      const name = this.name(u(0)), ns = this.name(u(1));
      this.types.push({ name, ns, full: ns ? `${ns}.${name}` : name, flags: u(lead.flags), fieldStart: b.readInt32LE(p + s * 4), methodStart: b.readInt32LE(p + (s + 1) * 4), propStart: b.readInt32LE(p + (s + 3) * 4), methodCount: b.readUInt16LE(c), fieldCount: b.readUInt16LE(c + 4), token: b.readUInt32LE(p + tsz - 4), declaring: b.readInt32LE(p + lead.decl * 4), parent: b.readInt32LE(p + lead.parent * 4), image: -1, byval: b.readInt32LE(p + lead.byval * 4) });
    }
    for (let i = 0; (i + 1) * msz <= meth.size; i++) { const p = meth.off + i * msz; this.methods.push({ name: this.name(b.readUInt32LE(p)), type: b.readInt32LE(p + 4), ret: b.readInt32LE(p + 8), paramStart: b.readInt32LE(p + (msz === 36 ? 16 : 12)), token: b.readUInt32LE(p + msz - 12), flags: b.readUInt16LE(p + msz - 8), paramCount: b.readUInt16LE(p + msz - 2) }); }
    for (let i = 0; (i + 1) * fsz <= fld.size; i++) { const p = fld.off + i * fsz; this.fields.push({ name: this.name(b.readUInt32LE(p)), type: b.readInt32LE(p + 4), token: b.readUInt32LE(p + fsz - 4) }); }
    for (let i = 0; (i + 1) * psz <= par.size; i++) { const p = par.off + i * psz; this.params.push({ name: this.name(b.readUInt32LE(p)), type: b.readInt32LE(p + psz - 4) }); }
    // Images : repérées parmi les sections suivantes
    for (const k of [20, 21, 22]) {
      const s = sec(k);
      for (const z of [40, 36, 32, 28, 24]) {
        if (!s.size || s.size % z) continue;
        const l = [];
        for (let i = 0; i < s.size / z; i++) { const p = s.off + i * z; const n = this.name(b.readUInt32LE(p)); if (!/\.(dll|exe)$|^__Generated$/i.test(n)) break; l.push({ name: n, typeStart: b.readInt32LE(p + 8), typeCount: b.readUInt32LE(p + 12), token: b.readUInt32LE(p + (z >= 32 ? 28 : 20)) }); }
        if (l.length === s.size / z && l.length) { this.images = l; break; }
      }
      if (this.images.length) break;
    }
    this.images.forEach((im, k) => { for (let i = im.typeStart; i < im.typeStart + im.typeCount && i < this.types.length; i++) if (this.types[i]) this.types[i].image = k; });
    for (const t of this.types) { const seen = new Set<number>(); let d = t.declaring, full = t.name; void d; void seen; void full; }
    if (!this.images.length) this.warnings.push('table des images non reconnue : rattachement aux fonctions natives impossible');
  }
  name(i: number): string { const p = this.#str + i; if (p < this.#str || p >= this.#strEnd) return ''; const e = this.b.indexOf(0, p); return this.b.toString('utf8', p, e < 0 ? this.#strEnd : Math.min(e, this.#strEnd)); }
  methodName(m: Md): string { const t = this.types[m.type]; return `${t ? t.full : '?'}::${m.name}`; }
  sig(m: Md): string { return `${m.name}(${Array.from({ length: m.paramCount }, (_, i) => this.params[m.paramStart + i]?.name ?? `p${i}`).join(', ')})`; }
  classText(t: Td, addr?: Map<number, number>, fmt?: (a: number) => string): string { const out = [`// ${this.images[t.image]?.name ?? ''}\n${t.flags & 0x20 ? 'interface' : 'class'} ${t.full}`, '{']; for (let i = 0; i < t.fieldCount; i++) { const f = this.fields[t.fieldStart + i]; if (f) out.push(`    ${f.name};`); } for (let i = 0; i < t.methodCount; i++) { const m = this.methods[t.methodStart + i]; if (!m) continue; const a = addr?.get(t.methodStart + i); out.push(`    ${m.flags & 0x10 ? 'static ' : ''}${this.sig(m)};${a && fmt ? ` // ${fmt(a)}` : ''}`); } out.push('}'); return out.join('\n'); }
  /** Adresse native de chaque méthode (index de méthode → adresse), par les modules Il2CppCodeGenModule. */
  link(p: Program): Map<number, number> {
    const out = new Map<number, number>(), ps = p.psize, file = Buffer.from(p.file.buffer, p.file.byteOffset, p.file.byteLength);
    for (const im of this.images) {
      if (!/\.dll$/i.test(im.name)) continue;
      const key = Buffer.from(im.name + '\0', 'latin1');
      for (let o = file.indexOf(key); o >= 0; o = file.indexOf(key, o + 1)) {
        if (o > 0 && file[o - 1] !== 0) continue;
        const sa = p.fromFileOff(o);
        if (sa < 0) continue;
        const at = this.#findPtr(p, sa);
        let done = false;
        for (const a of at) {
          const cnt = p.num(a + ps, 4), arr = p.ptr(a + ps * 2);
          if (cnt > 0 && cnt < 2_000_000 && arr > 0 && p.mapped(arr)) {
            let hits = 0;
            const t = this.types.slice(im.typeStart, im.typeStart + im.typeCount);
            for (const td of t) for (let i = 0; i < td.methodCount; i++) { const m = this.methods[td.methodStart + i]; if (!m) continue; const idx = (m.token & 0xffffff) - 1; if (idx < 0 || idx >= cnt) continue; let fa = p.ptr(arr + idx * ps); if (fa <= 0) continue; if (p.arch.cpu === 'arm' && fa & 1) fa -= 1; if (!p.isExec(fa)) continue; out.set(td.methodStart + i, fa); hits++; }
            if (hits) { done = true; break; }
          }
        }
        if (done) break;
      }
    }
    return out;
  }
  #ptrIndex?: Map<number, number[]>; #ptrProg?: Program;
  #findPtr(p: Program, target: number): number[] {
    if (!this.#ptrIndex || this.#ptrProg !== p) {
      // Index des pointeurs vers les chaînes de noms d'images (données non exécutables)
      const want = new Set<number>(), idx = new Map<number, number[]>(), file = Buffer.from(p.file.buffer, p.file.byteOffset, p.file.byteLength);
      for (const im of this.images) { const key = Buffer.from(im.name + '\0', 'latin1'); for (let o = file.indexOf(key); o >= 0; o = file.indexOf(key, o + 1)) { const a = p.fromFileOff(o); if (a >= 0) want.add(a); } }
      for (const s of p.segs) { if (s.x) continue; for (let a = s.start; a + p.psize <= s.end; a += p.psize) { const v = p.ptr(a); if (v > 0 && want.has(v)) { const l = idx.get(v); if (l) l.push(a); else idx.set(v, [a]); } } }
      this.#ptrIndex = idx; this.#ptrProg = p;
    }
    return this.#ptrIndex.get(target) ?? [];
  }
}
/** Instantanés Dart AOT (Flutter). */
export function dartInfo(p: Program): any {
  const out: any = { symboles: {} };
  for (const n of ['_kDartVmSnapshotData', '_kDartVmSnapshotInstructions', '_kDartIsolateSnapshotData', '_kDartIsolateSnapshotInstructions', '_kDartSnapshotBuildId']) { const a = p.byName.get(n); if (a !== undefined) out.symboles[n] = p.fmt(a); }
  const a = p.byName.get('_kDartVmSnapshotData') ?? p.byName.get('_kDartIsolateSnapshotData');
  if (a !== undefined) { const r = p.read(a, 4096), b = r && Buffer.from(r); if (b && b.readUInt32LE(0) === 0xdcdcf5f5) { out.magie = 'valide'; out.taille = Number(b.readBigUInt64LE(4)); out.genre = ['Full', 'FullCore', 'FullJIT', 'FullAOT', 'Module', 'None', 'Invalid'][Number(b.readBigUInt64LE(12))] ?? Number(b.readBigUInt64LE(12)); const z = b.indexOf(0, 20 + 32); out.empreinte_version = b.toString('latin1', 20, 52); out.options = b.toString('latin1', 52, z < 0 ? 400 : z); } }
  return out;
}
/** En-tête d'un cache de code V8. */
export function v8Cache(b: Buffer): any { const magic = b.readUInt32LE(0); if ((magic & 0xffff0000) >>> 0 !== 0xc0de0000 >>> 0 && (magic >>> 16) !== 0xc0de) throw new Error('Cache de code V8 attendu (0xC0DExxxx)'); return { magie: '0x' + magic.toString(16), empreinte_version: '0x' + b.readUInt32LE(4).toString(16), empreinte_source: b.readUInt32LE(8), taille_source: b.readUInt32LE(8) & 0x7fffffff, empreinte_options: '0x' + b.readUInt32LE(12).toString(16), charge_utile: b.readUInt32LE(b.length > 24 ? 16 : 12), taille_fichier: b.length, chaines: [...b.toString('latin1').matchAll(/[\x20-\x7e]{6,}/g)].length }; }
