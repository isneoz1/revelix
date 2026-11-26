// Ressources Apple compilées : NIB (NIBArchive), catalogues Assets.car (BOMStore).
import { Bin } from '../util/bin.ts';
import { Uid } from './serial.ts';

// ---------- NIBArchive ----------
export const isNibArchive = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, Math.min(10, b.length)).toString('latin1') === 'NIBArchive';
export function nibArchive(d: Uint8Array): { objects: { cls: string; values: [string, any][] }[]; version: string } {
  const b = new Bin(d);
  let p = 0;
  const vi = () => { let v = 0, s = 0; for (;;) { const x = b.u8(p++); v += (x & 127) * 2 ** s; s += 7; if (x & 128) return v; } };
  const [no, oo, nk, ok, nv, ov, nc, oc] = Array.from({ length: 8 }, (_, i) => b.u32(18 + i * 4));
  p = ok;
  const keys = Array.from({ length: nk }, () => { const n = vi(), s = Buffer.from(d.buffer, d.byteOffset + p, n).toString('utf8'); p += n; return s; });
  p = oc;
  const classes = Array.from({ length: nc }, () => { const n = vi(), ex = vi(); p += ex * 4; const s = Buffer.from(d.buffer, d.byteOffset + p, n).toString('utf8').replace(/\0+$/, ''); p += n; return s; });
  p = ov;
  const values: [string, any][] = Array.from({ length: nv }, () => {
    const k = keys[vi()], t = b.u8(p++);
    let v: any;
    switch (t) { case 0: v = b.i8(p); p++; break; case 1: v = b.i16(p); p += 2; break; case 2: v = b.i32(p); p += 4; break; case 3: v = Number(b.i64(p)); p += 8; break; case 4: v = true; break; case 5: v = false; break; case 6: v = b.f32(p); p += 4; break; case 7: v = b.f64(p); p += 8; break; case 8: { const n = vi(); v = Buffer.from(d.buffer, d.byteOffset + p, n); p += n; break; } case 9: v = null; break; case 10: v = { ref: b.u32(p) }; p += 4; break; default: throw new Error(`valeur NIB de type ${t}`); }
    return [k, v];
  });
  p = oo;
  const objects = Array.from({ length: no }, () => { const c = vi(), s = vi(), n = vi(); return { cls: classes[c] ?? `classe${c}`, values: values.slice(s, s + n) }; });
  return { objects, version: `${b.u32(10)}.${b.u32(14)}` };
}
/** Arbre lisible de l'interface : vues, textes, actions, contraintes. */
export function nibSummary(d: Uint8Array): any {
  const { objects, version } = nibArchive(d), get = (o: any, k: string) => o?.values.find((v: any) => v[0] === k)?.[1], obj = (v: any) => (v && typeof v === 'object' && 'ref' in v ? objects[v.ref] : undefined);
  const str = (v: any): string | undefined => { const o = obj(v); if (!o) return Buffer.isBuffer(v) ? v.toString('utf8') : undefined; if (/^NS(Localizable|Mutable)?String$/.test(o.cls)) { const x = get(o, 'NS.bytes') ?? get(o, 'NSDev'); return Buffer.isBuffer(x) ? x.toString('utf8') : typeof x === 'object' ? str(x) : undefined; } return undefined; };
  const items = (v: any): any[] => { const o = obj(v); return o && /Array|Set/.test(o.cls) ? o.values.filter((x) => x[0] === 'UINibEncoderEmptyKey').map((x) => obj(x[1])).filter(Boolean) : []; };
  const texts = [...new Set(objects.flatMap((o) => o.values.flatMap(([k, v]) => (/Text|Title|Placeholder|Prompt|Label|Contents$|ToolTip/i.test(k) ? [str(v)] : [])).filter(Boolean)))], count = new Map<string, number>();
  for (const o of objects) count.set(o.cls, (count.get(o.cls) ?? 0) + 1);
  const actions = objects.filter((o) => /Event|Action|Outlet/.test(o.cls)).map((o) => ({ genre: o.cls, selecteur: str(get(o, 'UIAction') ?? get(o, 'UILabel') ?? get(o, 'NSLabel')), source: obj(get(o, 'UISource') ?? get(o, 'NSSource'))?.cls, cible: obj(get(o, 'UIDestination') ?? get(o, 'NSDestination'))?.cls })).filter((x) => x.selecteur);
  const custom = [...new Set(objects.flatMap((o) => o.values.filter(([k]) => /ClassName$|UIOriginalClassName/.test(k)).map(([, v]) => str(v))).filter(Boolean))];
  const KIDS = ['UISubviews', 'NSSubviews', 'NSMenuItems', 'NSTabViewItems', 'NSTableColumns'], ONE = ['NSWindowView', 'NSContentView', 'NSSubmenu', 'NSDocView', 'NSView', 'UIView'];
  const kidsOf = (o: any): any[] => [...KIDS.flatMap((k) => items(get(o, k))), ...ONE.map((k) => obj(get(o, k))).filter((x: any) => x && /View|Menu|Window|Cell/.test(x.cls))];
  const label = (o: any): string | undefined => { for (const [k, v] of o.values) if (/^(UI(Text|Title|Placeholder|NormalTitle)|NS(Title|Contents|WindowTitle))$/.test(k)) { const t = str(v); if (t) return t; } const c = obj(get(o, 'NSCell')); return c && c !== o ? label(c) : undefined; };
  const seen = new Set<any>(), tree = (o: any, dep = 0): string[] => { if (!o || seen.has(o) || dep > 30) return []; seen.add(o); const t = label(o); return [`${'  '.repeat(dep)}${str(get(o, 'UIClassName')) ?? str(get(o, 'NSClassName')) ?? o.cls}${t ? ` « ${t} »` : ''}`, ...kidsOf(o).flatMap((c) => tree(c, dep + 1))]; };
  const roots = objects.filter((o) => kidsOf(o).length), kids = new Set(roots.flatMap(kidsOf)), forest = roots.filter((o) => !kids.has(o) && !/Array|Set|Data$/.test(o.cls)).flatMap((o) => tree(o));
  return { format: `NIBArchive ${version}`, objets: objects.length, classes: [...count].sort((a, b) => b[1] - a[1]).slice(0, 30).map(([k, n]) => `${k} ×${n}`), classes_personnalisees: custom, textes: texts, connexions: actions, arbre: forest.slice(0, 300) };
}
export const nibObjects = (d: Uint8Array) => nibArchive(d).objects.map((o, i) => ({ indice: i, classe: o.cls, valeurs: Object.fromEntries(o.values.map(([k, v]) => [k, Buffer.isBuffer(v) ? (/^[\x20-\x7e\s]*$/.test(v.toString('latin1')) && v.length < 200 ? v.toString('utf8') : `${v.length} octets`) : v && typeof v === 'object' ? `→ ${v.ref}` : v])) }));

/** NIB de macOS (archive à clés) : menus, fenêtres, vues, connexions et actions. */
export function nibKeyed(p: any): any {
  const O: any[] = p.$objects ?? [], at = (v: any): any => (v instanceof Uid ? O[v.n] : v), cls = (o: any): string => (o && typeof o === 'object' ? at(o.$class)?.$classname ?? '' : '');
  const str = (v: any): string | undefined => { const o = at(v); return typeof o === 'string' ? (o === '$null' ? undefined : o) : o && typeof o === 'object' && typeof o['NS.string'] === 'string' ? o['NS.string'] : undefined; };
  const arr = (v: any): any[] => { const o = at(v); return Array.isArray(o) ? o.map(at) : o && Array.isArray(o['NS.objects']) ? o['NS.objects'].map(at) : []; };
  const label = (o: any): string => str(o?.NSTitle) ?? str(o?.NSWindowTitle) ?? str(o?.NSContents) ?? str(at(o?.NSCell)?.NSContents) ?? str(o?.NSLabel) ?? '';
  const nameOf = (o: any): string => { const c = str(o?.NSClassName) ?? cls(o), l = label(o); return l ? `${c} « ${l} »` : c; };
  const count = new Map<string, number>(), texts = new Set<string>(), seen = new Set<any>(), conns: any[] = [], custom = new Set<string>();
  for (const o of O) {
    const c = cls(o);
    if (!c) continue;
    count.set(c, (count.get(c) ?? 0) + 1);
    for (const k of ['NSTitle', 'NSContents', 'NSWindowTitle', 'NSPlaceholderString', 'NSToolTip', 'NSAlternateContents', 'NSMarker']) { const s = str(o[k]); if (s && k !== 'NSMarker') texts.add(s); }
    if (/Connector$/.test(c)) conns.push({ genre: c.replace(/^NSNib|^NSIB/, '').replace(/Connector$/, ''), selecteur: str(o.NSLabel), source: nameOf(at(o.NSSource)), cible: nameOf(at(o.NSDestination)) });
    if (c === 'NSCustomObject' || c === 'NSCustomView' || c === 'NSClassSwapper') { const n = str(o.NSClassName) ?? str(o.NSOriginalClassName); if (n && !/^NS/.test(n)) custom.add(n); }
  }
  const tree = (o: any, d = 0): string[] => {
    if (!o || typeof o !== 'object' || seen.has(o) || d > 40) return [];
    seen.add(o);
    const kids = [...arr(o.NSMenuItems), ...(o.NSSubmenu !== undefined ? [at(o.NSSubmenu)] : []), ...arr(o.NSSubviews), ...(o.NSWindowView !== undefined ? [at(o.NSWindowView)] : []), ...(o.NSContentView !== undefined ? [at(o.NSContentView)] : []), ...arr(o.NSTabViewItems), ...(o.NSView !== undefined && cls(o) === 'NSTabViewItem' ? [at(o.NSView)] : [])], key = str(o.NSKeyEquiv);
    return [`${'  '.repeat(d)}${nameOf(o)}${key ? `  (⌘${key})` : ''}`, ...kids.flatMap((k) => tree(k, d + 1))];
  };
  const isRoot = (o: any) => /^(NSMenu|NSWindowTemplate|NSCustomView|NSView)$/.test(cls(o)), children = new Set(O.flatMap((o) => (o && typeof o === 'object' ? [...arr(o.NSMenuItems), at(o.NSSubmenu), ...arr(o.NSSubviews), at(o.NSWindowView), at(o.NSContentView)] : [])).filter(Boolean));
  const roots = O.filter((o) => isRoot(o) && !children.has(o)).flatMap((o) => tree(o));
  return { format: 'NIB (archive à clés)', objets: O.length, classes: [...count].sort((a, b) => b[1] - a[1]).slice(0, 40).map(([k, n]) => `${k} ×${n}`), classes_personnalisees: [...custom], textes: [...texts], connexions: conns, arbre: roots.slice(0, 500) };
}

// ---------- Assets.car ----------
export const isBom = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, Math.min(8, b.length)).toString('latin1') === 'BOMStore';
const ATTR: Record<number, string> = { 1: 'element', 2: 'part', 3: 'size', 4: 'direction', 6: 'value', 7: 'appearance', 8: 'dimension1', 9: 'dimension2', 10: 'state', 11: 'layer', 12: 'scale', 13: 'localization', 14: 'presentationState', 15: 'idiom', 16: 'subtype', 17: 'identifier', 18: 'previousValue', 19: 'previousState', 20: 'sizeClassH', 21: 'sizeClassV', 22: 'memoryClass', 23: 'graphicsClass', 24: 'gamut', 25: 'deploymentTarget' };
const IDIOM = ['universel', 'iPhone', 'iPad', 'TV', 'CarPlay', 'Watch', 'marketing'], LAYOUT: Record<number, string> = { 6: 'dégradé', 7: 'effet', 9: 'vecteur', 10: 'une partie', 11: 'une partie redimensionnable', 12: 'une partie', 23: 'trois parties', 34: 'neuf parties', 40: 'animation', 1000: 'données', 1001: 'lien externe', 1002: 'pile de calques', 1003: 'référence interne', 1004: 'image compacte', 1005: 'liste de noms', 1006: 'objet inconnu', 1007: 'texture', 1008: 'image de texture', 1009: 'couleur', 1010: 'multi-tailles', 1012: 'recette', 1013: 'données de modèle', 1019: 'pile d’icône', 1020: 'groupe d’icône', 1021: 'dégradé nommé' };
export function bomStore(d: Uint8Array): { vars: Map<string, number>; block: (i: number) => Uint8Array; tree: (n: string) => { k: Uint8Array; v: Uint8Array }[] } {
  const b = new Bin(d, false), io = b.u32(16), vo = b.u32(24), vars = new Map<string, number>();
  let p = vo + 4;
  for (let i = 0, n = b.u32(vo); i < n && b.has(p, 5); i++) { const ix = b.u32(p), l = b.u8(p + 4); vars.set(Buffer.from(d.buffer, d.byteOffset + p + 5, l).toString('latin1'), ix); p += 5 + l; }
  const block = (i: number) => { const a = b.u32(io + 4 + i * 8), l = b.u32(io + 8 + i * 8); return d.subarray(a, a + l); };
  const tree = (n: string) => {
    const out: { k: Uint8Array; v: Uint8Array }[] = [], ix = vars.get(n);
    if (ix === undefined) return out;
    const t = new Bin(block(ix), false);
    let cur = t.u32(8), q = new Bin(block(cur), false);
    for (let g = 0; g < 40 && !q.u16(0); g++) { cur = q.u32(12); q = new Bin(block(cur), false); }
    for (let g = 0; g < 100_000; g++) { const c = q.u16(2); for (let i = 0; i < c && q.has(12 + i * 8, 8); i++) out.push({ v: block(q.u32(12 + i * 8)), k: block(q.u32(16 + i * 8)) }); const f = q.u32(4); if (!f) break; q = new Bin(block(f), false); }
    return out;
  };
  return { vars, block, tree };
}
export function assetsCar(d: Uint8Array): any {
  const s = bomStore(d), txt = (u: Uint8Array) => Buffer.from(u.buffer, u.byteOffset, u.length).toString('utf8').replace(/\0+$/, ''), out: any = { format: 'Assets.car', blocs: [...s.vars.keys()] };
  const hi = s.vars.get('CARHEADER');
  if (hi === undefined) return { format: 'BOM (liste de fichiers d’un paquet Apple)', blocs: [...s.vars.keys()], fichiers: bomPaths(s) };
  const h = new Bin(s.block(hi)), kf = s.vars.get('KEYFORMAT'), names = new Map<number, string>();
  out.version = { coreui: h.u32(4), stockage: h.u32(8), outil: txt(s.block(hi).subarray(20, 148)), versions: txt(s.block(hi).subarray(148, 404)).slice(0, 120) };
  const em = s.vars.get('EXTENDED_METADATA');
  if (em !== undefined) { const u = s.block(em), L = [4, 260, 516, 772].map((o) => txt(u.subarray(o, o + 256)).split('\0')[0]).filter(Boolean); out.plateforme = L; }
  const K = kf !== undefined ? (() => { const q = new Bin(s.block(kf)); return Array.from({ length: q.u32(8) }, (_, i) => q.u32(12 + i * 4)); })() : [];
  for (const { k, v } of s.tree('FACETKEYS')) { const q = new Bin(v), n = q.u16(4); for (let i = 0; i < n && q.has(6 + i * 4, 4); i++) if (q.u16(6 + i * 4) === 17) names.set(q.u16(8 + i * 4), txt(k)); }
  out.images = s.tree('RENDITIONS').map(({ k, v }) => {
    const q = new Bin(v), kb = new Bin(k), key: Record<string, number> = {};
    K.forEach((a, i) => { if (kb.has(i * 2, 2)) key[ATTR[a] ?? `a${a}`] = kb.u16(i * 2); });
    if (txt(v.subarray(0, 4)) !== 'ISTC') return { nom: names.get(key.identifier) };
    const fl = q.u32(8), layout = q.u16(36), nm = txt(v.subarray(40, 168)).split('\0')[0], tvl = q.u32(168), len = q.u32(180), pf = txt(v.subarray(24, 28)).split('').reverse().join(''), data = v.subarray(184 + tvl, 184 + tvl + len), tag = txt(data.subarray(0, 4));
    const color = layout === 1009 && tag === 'RLOC' ? (() => { const c = new Bin(data), n = c.u32(12); return Array.from({ length: Math.min(n, 5) }, (_, i) => +c.f64(16 + i * 8).toFixed(4)); })() : undefined;
    return { nom: names.get(key.identifier) ?? nm, fichier: nm, type: LAYOUT[layout] ?? layout, ...(q.u32(12) ? { taille: `${q.u32(12)}×${q.u32(16)}` } : {}), echelle: q.u32(20) ? q.u32(20) / 100 : undefined, pixels: pf.trim() || undefined, appareil: IDIOM[key.idiom], apparence: key.appearance || undefined, octets: len, couleur: color, vectoriel: !!(fl & 4) || undefined };
  });
  out.total = out.images.length;
  return out;
}
function bomPaths(s: ReturnType<typeof bomStore>): string[] { const nodes = new Map<number, { n: string; p: number }>(); for (const { k, v } of s.tree('Paths')) { const kb = new Bin(k, false), vb = new Bin(v, false); nodes.set(vb.u32(0), { p: kb.u32(0), n: Buffer.from(k.buffer, k.byteOffset + 4, k.length - 4).toString('utf8').replace(/\0+$/, '') }); } const full = (i: number, d = 0): string => { const x = nodes.get(i); return !x || d > 64 ? '' : `${x.p ? full(x.p, d + 1) + '/' : ''}${x.n}`; }; return [...nodes.keys()].map((i) => full(i)).sort().slice(0, 20000); }
