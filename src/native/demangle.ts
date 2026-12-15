// Demangling: Itanium C++, MSVC C++, Rust (legacy and v0), D, and partial reading of Swift.

import { followedBy } from '../util/scan.ts';

const cache = new Map<string, string | null>();

/** What /(^|::)~?(\w+)(<.*>)?::~?\2$/ tests (a constructor or destructor: the last name repeats the one before it), in linear time. */
export function isCtorName(s: string): boolean {
  const k = s.lastIndexOf('::');
  if (k < 0) return false;
  const y = s.slice(k + 2).replace(/^~/, '');
  if (!/^\w+$/.test(y)) return false;
  const p = s.slice(0, k), tpl = p.endsWith('>'), line = tpl ? /(?<!.).*$/.exec(p)!.index : 0;
  const fits = (i: number): boolean => {
    if (p[i] === '~') i++;
    if (!p.startsWith(y, i)) return false;
    const e = i + y.length;
    return e === p.length || (tpl && p[e] === '<' && e >= line);
  };
  if (fits(0)) return true;
  for (let c = p.indexOf('::'); c >= 0; c = p.indexOf('::', c + 1)) if (fits(c + 2)) return true;
  return false;
}

/** Where / (\[[^\]]*\])$/ matches, in linear time: the first " [" after the last "]" but the final one (-1: none). */
const lastGroupAt = (t: string): number => {
  if (!t.endsWith(']')) return -1;
  const i = t.indexOf(' [', t.lastIndexOf(']', t.length - 2) + 1);
  return i >= 0 && i + 2 < t.length ? i : -1;
};
/** Readable name, or undefined if the name is not mangled. */
export function demangle(n: string): string | undefined {
  if (n.length < 3) return undefined;
  let r = cache.get(n);
  if (r === undefined) {
    r = null;
    try { r = run(n); } catch { /* not recognized */ }
    if (cache.size > 200_000) cache.clear();
    cache.set(n, r);
  }
  return r ?? undefined;
}
function run(n: string): string | null {
  const s = n.replace(/@@?[A-Z]+_[\d.]+$/, '');
  if (s.startsWith('_ZN') && /17h[0-9a-f]{16}E/.test(s)) return rustLegacy(s);
  if (/^_{1,4}Z/.test(s)) return new Itanium(s.replace(/^_+Z/, '')).top();
  if (/^_?_?R[A-Z0-9]/.test(s) && /^_?R[NMXYCIB0-9]/.test(s.replace(/^__/, '_'))) return new RustV0(s.replace(/^_+R/, '')).top();
  if (s.startsWith('?')) return new Msvc(s).top();
  if (/^_?\$[sS]/.test(s) || /^_T0/.test(s)) return swift(s);
  if (/^_D\d/.test(s)) return dlang(s);
  const im = s.match(/^__imp_(.+)$/);
  if (im) { const x = run(im[1]); return x ? `__imp_${x}` : null; }
  return null;
}

// ---------- Legacy Rust ----------
function rustLegacy(s: string): string | null {
  let p = s.indexOf('_ZN') + 3;
  const parts: string[] = [];
  while (p < s.length && s[p] !== 'E') {
    const m = s.slice(p).match(/^\d+/);
    if (!m) return null;
    p += m[0].length;
    const len = Number(m[0]);
    parts.push(s.slice(p, p + len));
    p += len;
  }
  if (/^h[0-9a-f]{16}$/.test(parts[parts.length - 1] ?? '')) parts.pop();
  const E: Record<string, string> = { SP: '@', BP: '*', RF: '&', LT: '<', GT: '>', LP: '(', RP: ')', C: ',' };
  return parts.map((x) => x.replace(/^_\$/, '$').replace(/\$(SP|BP|RF|LT|GT|LP|RP|C)\$/g, (_, k) => E[k]).replace(/\$u([0-9a-f]+)\$/g, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/\.\./g, '::')).join('::');
}

// ---------- Rust v0 ----------
class RustV0 {
  s: string; p = 0; depth = 0;
  constructor(s: string) { this.s = s; }
  top(): string | null { if (/\d/.test(this.s[0])) this.p = 1; const r = this.path(); return r; }
  b62(): number { if (this.s[this.p] === '_') { this.p++; return 0; } let v = 0; for (;;) { const c = this.s[this.p++]; if (c === '_') return v + 1; v = v * 62 + (c >= '0' && c <= '9' ? c.charCodeAt(0) - 48 : c >= 'a' && c <= 'z' ? c.charCodeAt(0) - 87 : c.charCodeAt(0) - 29); if (this.p > this.s.length) throw new Error(); } }
  dis(): number { if (this.s[this.p] === 's') { this.p++; return this.b62() + 1; } return 0; }
  ident(): string { const d = this.dis(); const u = this.s[this.p] === 'u'; if (u) this.p++; const m = this.s.slice(this.p).match(/^(\d+)_?/); if (!m) throw new Error(); this.p += m[0].length; const n = Number(m[1]); const r = this.s.slice(this.p, this.p + n); this.p += n; return u ? puny(r) : r || (d ? `{closure#${d}}` : '{closure#0}'); }
  back(f: () => string): string { const at = this.b62(), sv = this.p; this.p = at; const r = f(); this.p = sv; return r; }
  path(): string {
    if (++this.depth > 200) throw new Error();
    const c = this.s[this.p++];
    let r: string;
    switch (c) {
      case 'C': r = this.ident(); break;
      case 'N': { const ns = this.s[this.p++], pr = this.path(); const d0 = this.p; const id = this.ident(); void d0; r = ns === 'C' ? `${pr}::{closure${id.startsWith('{closure') ? id.slice(8, -1) : ':' + id}}` : ns === 'S' ? `${pr}::{shim:${id}}` : `${pr}::${id}`; break; }
      case 'M': { this.dis(); this.path(); r = `<${this.type()}>`; break; }
      case 'X': { this.dis(); this.path(); const t = this.type(); r = `<${t} as ${this.path()}>`; break; }
      case 'Y': { const t = this.type(); r = `<${t} as ${this.path()}>`; break; }
      case 'I': { const b = this.path(), a: string[] = []; while (this.s[this.p] !== 'E') { if (this.p >= this.s.length) throw new Error(); a.push(this.arg()); } this.p++; r = `${b}::<${a.join(', ')}>`; break; }
      case 'B': r = this.back(() => this.path()); break;
      default: throw new Error();
    }
    this.depth--;
    return r;
  }
  arg(): string { if (this.s[this.p] === 'L') { this.p++; const n = this.b62(); return n ? `'${n}` : "'_"; } if (this.s[this.p] === 'K') { this.p++; return this.konst(); } return this.type(); }
  konst(): string { const t = this.s[this.p]; if (t === 'p') { this.p++; return '_'; } if (t === 'B') { this.p++; return this.back(() => this.konst()); } this.p++; const m = this.s.slice(this.p).match(/^(n?[0-9a-f]*)_/); if (!m) throw new Error(); this.p += m[0].length; return t === 'b' ? (m[1] === '1' ? 'true' : 'false') : t === 'c' ? `'${String.fromCodePoint(parseInt(m[1], 16))}'` : String(BigInt('0x' + (m[1].replace('n', '') || '0')) * (m[1][0] === 'n' ? -1n : 1n)); }
  type(): string {
    const B: Record<string, string> = { a: 'i8', b: 'bool', c: 'char', d: 'f64', e: 'str', f: 'f32', h: 'u8', i: 'isize', j: 'usize', l: 'i32', m: 'u32', n: 'i128', o: 'u128', s: 'i16', t: 'u16', u: '()', v: '...', x: 'i64', y: 'u64', z: '!', p: '_' };
    const c = this.s[this.p];
    if (B[c]) { this.p++; return B[c]; }
    const life = () => { if (this.s[this.p] === 'L') { this.p++; const n = this.b62(); return n ? `'${n} ` : ''; } return ''; };
    switch (c) {
      case 'A': { this.p++; const t = this.type(); return `[${t}; ${this.konst()}]`; }
      case 'S': this.p++; return `[${this.type()}]`;
      case 'T': { this.p++; const a: string[] = []; while (this.s[this.p] !== 'E') a.push(this.type()); this.p++; return `(${a.join(', ')}${a.length === 1 ? ',' : ''})`; }
      case 'R': this.p++; return `&${life()}${this.type()}`;
      case 'Q': this.p++; return `&${life()}mut ${this.type()}`;
      case 'P': this.p++; return `*const ${this.type()}`;
      case 'O': this.p++; return `*mut ${this.type()}`;
      case 'F': { this.p++; if (this.s[this.p] === 'G') { this.p++; this.b62(); } let u = ''; if (this.s[this.p] === 'U') { this.p++; u = 'unsafe '; } if (this.s[this.p] === 'K') { this.p++; if (this.s[this.p] === 'C') { this.p++; u += 'extern "C" '; } else u += `extern "${this.ident()}" `; } const a: string[] = []; while (this.s[this.p] !== 'E') a.push(this.type()); this.p++; const r = this.type(); return `${u}fn(${a.join(', ')})${r === '()' ? '' : ` -> ${r}`}`; }
      case 'D': { this.p++; if (this.s[this.p] === 'G') { this.p++; this.b62(); } const a: string[] = []; while (this.s[this.p] !== 'E') { let t = this.path(); while (this.s[this.p] === 'p') { this.p++; const n = this.ident(); t += `<${n} = ${this.type()}>`; } a.push(t); } this.p++; life(); return `dyn ${a.join(' + ')}`; }
      case 'B': this.p++; return this.back(() => this.type());
      default: return this.path();
    }
  }
}
function puny(s: string): string {
  try {
    const i = s.lastIndexOf('_');
    let out = [...(i > 0 ? s.slice(0, i) : '')].map((c) => c.codePointAt(0)!), n = 128, idx = 0, bias = 72;
    const inp = s.slice(i + 1);
    for (let p = 0; p < inp.length;) {
      const old = idx;
      let w = 1;
      for (let k = 36; ; k += 36) { const c = inp.charCodeAt(p++); const d = c >= 97 ? c - 97 : c - 22; idx += d * w; const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias; if (d < t) break; w *= 36 - t; }
      let dl = idx - old; dl = old === 0 ? Math.floor(dl / 700) : dl >> 1; dl += Math.floor(dl / (out.length + 1)); let k = 0; while (dl > 455) { dl = Math.floor(dl / 35); k += 36; } bias = k + Math.floor((36 * dl) / (dl + 38));
      n += Math.floor(idx / (out.length + 1)); idx %= out.length + 1; out = [...out.slice(0, idx), n, ...out.slice(idx)]; idx++;
    }
    return String.fromCodePoint(...out);
  } catch { return s; }
}

// ---------- D ----------
function dlang(s: string): string | null {
  let p = 2;
  const parts: string[] = [];
  for (;;) { const m = s.slice(p).match(/^\d+/); if (!m) break; p += m[0].length; parts.push(s.slice(p, p + Number(m[0]))); p += Number(m[0]); }
  return parts.length ? parts.join('.') : null;
}

// ---------- Swift (reading the identifiers) ----------
function swift(s: string): string | null {
  let p = s.search(/\$[sS]|_T0/) + 2;
  if (s.startsWith('_T0')) p = 3;
  const words: string[] = [], ids: string[] = [];
  const std: Record<string, string> = { SS: 'String', Si: 'Int', Sb: 'Bool', Sd: 'Double', Sf: 'Float', Sa: 'Array', SD: 'Dictionary', Sq: 'Optional', Sg: '?', Su: 'UInt', SV: 'UnsafeRawPointer' };
  while (p < s.length) {
    if (s[p] === '0' && /[a-zA-Z]/.test(s[p + 1] ?? '')) { // word substitution
      p++;
      let id = '';
      while (p < s.length && /[a-zA-Z]/.test(s[p])) { const c = s[p++]; const w = words[c.toLowerCase().charCodeAt(0) - 97]; if (w) id += w; if (c >= 'A' && c <= 'Z') break; }
      const m = s.slice(p).match(/^\d+/);
      if (m) { p += m[0].length; const n = Number(m[0]); id += s.slice(p, p + n); p += n; }
      if (id) ids.push(id);
      continue;
    }
    const m = s.slice(p).match(/^[1-9]\d*/);
    if (m) {
      p += m[0].length;
      const n = Number(m[0]), id = s.slice(p, p + n);
      if (id.length < n) break;
      p += n;
      ids.push(id);
      for (const w of id.match(/[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])/g) ?? []) if (w.length >= 2 && words.length < 26) words.push(w);
      continue;
    }
    const two = s.slice(p, p + 2);
    if (std[two] && ids.length) { p += 2; continue; }
    p++;
  }
  if (!ids.length) return null;
  const K: [RegExp, string][] = [[/fC$/, '.init (allocator)'], [/fc$/, '.init'], [/fD$/, '.deinit (deallocator)'], [/fd$/, '.deinit'], [/vg$/, ' (getter)'], [/vs$/, ' (setter)'], [/vM$/, ' (modify)'], [/Wl$/, ' (witness table accessor)'], [/Ma$/, ' (metadata accessor)'], [/Mn$/, ' (type descriptor)'], [/WP$/, ' (witness table)'], [/Mp$/, ' (protocol descriptor)'], [/TA$/, ' (partial apply)'], [/U_$/, ' (closure)'], [/To$/, ' (@objc)']];
  return ids.filter((x, i) => i === 0 || x !== ids[i - 1]).join('.') + (K.find(([r]) => r.test(s))?.[1] ?? '');
}

// ---------- Itanium ----------
const OPS: Record<string, string> = { nw: ' new', na: ' new[]', dl: ' delete', da: ' delete[]', ps: '+', ng: '-', ad: '&', de: '*', co: '~', pl: '+', mi: '-', ml: '*', dv: '/', rm: '%', an: '&', or: '|', eo: '^', aS: '=', pL: '+=', mI: '-=', mL: '*=', dV: '/=', rM: '%=', aN: '&=', oR: '|=', eO: '^=', ls: '<<', rs: '>>', lS: '<<=', rS: '>>=', eq: '==', ne: '!=', lt: '<', gt: '>', le: '<=', ge: '>=', ss: '<=>', nt: '!', aa: '&&', oo: '||', pp: '++', mm: '--', cm: ',', pm: '->*', pt: '->', cl: '()', ix: '[]', qu: '?' };
const BT: Record<string, string> = { v: 'void', w: 'wchar_t', b: 'bool', c: 'char', a: 'signed char', h: 'unsigned char', s: 'short', t: 'unsigned short', i: 'int', j: 'unsigned int', l: 'long', m: 'unsigned long', x: 'long long', y: 'unsigned long long', n: '__int128', o: 'unsigned __int128', f: 'float', d: 'double', e: 'long double', g: '__float128', z: '...' };
const DT: Record<string, string> = { Dd: 'decimal64', De: 'decimal128', Df: 'decimal32', Dh: 'half', Di: 'char32_t', Ds: 'char16_t', Du: 'char8_t', Da: 'auto', Dc: 'decltype(auto)', Dn: 'std::nullptr_t' };
const SS: Record<string, string> = { St: 'std', Sa: 'std::allocator', Sb: 'std::basic_string', Ss: 'std::string', Si: 'std::istream', So: 'std::ostream', Sd: 'std::iostream' };
class Itanium {
  s: string; p = 0; subs: string[] = []; targs: string[] = []; depth = 0; tplCtx = false;
  constructor(s: string) { this.s = s; }
  c(n = 0) { return this.s[this.p + n]; }
  eat(x: string) { if (this.s.startsWith(x, this.p)) { this.p += x.length; return true; } return false; }
  top(): string | null { const r = this.encoding(); const rest = this.s.slice(this.p); return r + (rest.startsWith('.') ? ` [${rest.slice(1)}]` : ''); }
  encoding(): string {
    if (this.c() === 'T' || this.c() === 'G') return this.special();
    const { name, tpl, cv, conv } = this.name();
    if (this.p >= this.s.length || this.c() === 'E' || this.c() === '.') return name;
    let ret = '';
    if (tpl && !conv && !isCtorName(name.replace(/<[^<>]*>$/, ''))) ret = this.type() + ' ';
    const args: string[] = [];
    while (this.p < this.s.length && this.c() !== 'E' && this.c() !== '.') args.push(this.type());
    const a = args.length === 1 && args[0] === 'void' ? '' : args.filter(Boolean).join(', ');
    return `${ret}${name}(${a})${cv}`;
  }
  special(): string {
    if (this.eat('TV')) return `vtable for ${this.type()}`;
    if (this.eat('TT')) return `VTT for ${this.type()}`;
    if (this.eat('TI')) return `typeinfo for ${this.type()}`;
    if (this.eat('TS')) return `typeinfo name for ${this.type()}`;
    if (this.eat('GV')) return `guard variable for ${this.name().name}`;
    if (this.eat('GR')) return `reference temporary for ${this.name().name}`;
    if (this.eat('TW')) return `thread-local wrapper for ${this.name().name}`;
    if (this.eat('TH')) return `thread-local init for ${this.name().name}`;
    if (this.eat('Th')) { this.num(); this.eat('_'); return `non-virtual thunk to ${this.encoding()}`; }
    if (this.eat('Tv')) { this.num(); this.eat('_'); this.num(); this.eat('_'); return `virtual thunk to ${this.encoding()}`; }
    if (this.eat('Tc')) { for (let k = 0; k < 2; k++) { if (this.eat('h')) { this.num(); this.eat('_'); } else if (this.eat('v')) { this.num(); this.eat('_'); this.num(); this.eat('_'); } } return `covariant thunk to ${this.encoding()}`; }
    if (this.eat('TC')) { const a = this.type(); this.num(); this.eat('_'); return `construction vtable for ${this.type()}-in-${a}`; }
    throw new Error();
  }
  num(): number { const m = this.s.slice(this.p).match(/^n?\d+/); if (!m) return 0; this.p += m[0].length; return Number(m[0].replace('n', '-')); }
  name(): { name: string; tpl: boolean; cv: string; conv: boolean } {
    if (++this.depth > 256) throw new Error();
    try {
      if (this.c() === 'N') return this.nested();
      if (this.c() === 'Z') return { ...this.local(), conv: false };
      if (this.c() === 'S' && this.c(1) !== 't' ) {
        const n = this.sub();
        if (this.c() === 'I') return { name: n + this.tplArgs(), tpl: true, cv: '', conv: false };
        return { name: n, tpl: false, cv: '', conv: false };
      }
      let std = '';
      if (this.eat('St')) std = 'std::';
      const n = std + this.unqual('');
      if (this.c() === 'I') { this.subs.push(n); return { name: n + this.tplArgs(), tpl: true, cv: '', conv: /operator /.test(n) }; }
      return { name: n, tpl: false, cv: '', conv: /operator [\w:]/.test(n) };
    } finally { this.depth--; }
  }
  nested() {
    this.p++;
    let cv = '';
    while ('rVK'.includes(this.c() ?? '#')) { const q = this.s[this.p++]; cv += q === 'K' ? ' const' : q === 'V' ? ' volatile' : ' restrict'; }
    if (this.c() === 'R') { this.p++; cv += ' &'; } else if (this.c() === 'O') { this.p++; cv += ' &&'; }
    let cur = '', tpl = false, last = '', conv = false;
    while (this.c() !== 'E') {
      if (this.p >= this.s.length) throw new Error();
      const ch = this.c();
      if (ch === 'I') { cur += this.tplArgs(); tpl = true; this.subs.push(cur); continue; }
      tpl = false;
      if (ch === 'S' && this.c(1) !== 't') { cur = this.sub(); last = cur.replace(/<.*/, '').split('::').pop()!; continue; }
      if (ch === 'S' && this.c(1) === 't') { this.p += 2; cur = 'std'; continue; }
      if (ch === 'T') { cur = this.tparam(); this.subs.push(cur); continue; }
      if (ch === 'D' && (this.c(1) === 't' || this.c(1) === 'T')) { cur = this.type(); continue; }
      if (ch === 'M') { this.p++; continue; }
      const u = this.unqual(last);
      conv = /^operator [\w:]/.test(u);
      cur = cur ? `${cur}::${u}` : u;
      last = u.replace(/<.*/, '');
      if (this.c() !== 'E') this.subs.push(cur);
    }
    this.p++;
    return { name: cur, tpl, cv, conv };
  }
  local(): { name: string; tpl: boolean; cv: string } {
    this.p++;
    const f = this.encoding();
    if (!this.eat('E')) throw new Error();
    if (this.eat('s')) { if (this.eat('_')) this.num(); return { name: `${f}::string literal`, tpl: false, cv: '' }; }
    if (this.eat('d')) { this.num(); this.eat('_'); }
    const n = this.name();
    if (this.eat('_')) { if (this.eat('_')) { this.num(); this.eat('_'); } else this.num(); }
    return { name: `${f}::${n.name}`, tpl: n.tpl, cv: n.cv };
  }
  unqual(cls: string): string {
    const ch = this.c();
    let r: string;
    if (ch >= '0' && ch <= '9') { const n = this.num(); r = this.s.slice(this.p, this.p + n); if (r.length < n) throw new Error(); this.p += n; if (/^_GLOBAL__N/.test(r)) r = '(anonymous namespace)'; }
    else if (ch === 'C' && /[1-5I]/.test(this.c(1) ?? '')) { this.p += 2; if (this.s[this.p - 1] === 'I') { this.p++; this.type(); } r = cls; }
    else if (ch === 'D' && /[0-5]/.test(this.c(1) ?? '')) { this.p += 2; r = `~${cls}`; }
    else if (this.eat('DC')) { const a: string[] = []; while (!this.eat('E')) a.push(this.unqual('')); r = `[${a.join(', ')}]`; }
    else if (this.eat('Ut')) { const n = this.c() === '_' ? -1 : this.num(); this.eat('_'); r = `{unnamed type#${n + 2}}`; }
    else if (this.eat('Ul')) { const a: string[] = []; while (!this.eat('E')) { if (this.p >= this.s.length) throw new Error(); a.push(this.type()); } const n = this.c() === '_' ? -1 : this.num(); this.eat('_'); r = `{lambda(${a.filter((x) => x !== 'void').join(', ')})#${n + 2}}`; }
    else if (this.eat('cv')) r = `operator ${this.type()}`;
    else if (this.eat('li')) { const n = this.num(); r = `operator"" ${this.s.slice(this.p, this.p + n)}`; this.p += n; }
    else if (this.eat('L')) return this.unqual(cls);
    else { const op = OPS[this.s.slice(this.p, this.p + 2)]; if (!op) throw new Error(); this.p += 2; r = `operator${op}`; }
    while (this.eat('B')) { const n = this.num(); r += `[abi:${this.s.slice(this.p, this.p + n)}]`; this.p += n; }
    return r;
  }
  sub(): string {
    const two = this.s.slice(this.p, this.p + 2);
    if (SS[two]) { this.p += 2; return SS[two]; }
    this.p++;
    let i = 0;
    if (!this.eat('_')) { let v = 0; while (this.c() !== '_') { const ch = this.s[this.p++]; if (!ch) throw new Error(); v = v * 36 + parseInt(ch, 36); } this.p++; i = v + 1; }
    const r = this.subs[i];
    if (r === undefined) throw new Error();
    return r;
  }
  tparam(): string {
    this.p++;
    let i = 0;
    if (this.c() === 'L') { this.p++; this.num(); this.eat('_'); }
    if (!this.eat('_')) { i = this.num() + 1; this.eat('_'); }
    return this.targs[i] ?? `T${i}`;
  }
  tplArgs(): string {
    this.p++;
    const a: string[] = [];
    while (!this.eat('E')) { if (this.p >= this.s.length) throw new Error(); a.push(this.tplArg()); }
    this.targs = a;
    const t = a.filter((x) => x !== '').join(', ');
    return `<${t}${t.endsWith('>') ? ' ' : ''}>`;
  }
  tplArg(): string {
    if (this.c() === 'L') return this.literal();
    if (this.eat('X')) { const e = this.expr(); this.eat('E'); return e; }
    if (this.eat('J')) { const a: string[] = []; while (!this.eat('E')) { if (this.p >= this.s.length) throw new Error(); a.push(this.tplArg()); } return a.join(', '); }
    return this.type();
  }
  literal(): string {
    this.p++;
    if (this.eat('_Z') || (this.c() === 'Z' && ++this.p)) { const e = this.encoding(); this.eat('E'); return e; }
    const t = this.type();
    const m = this.s.slice(this.p).match(/^(n?[0-9a-f]*)E/);
    if (!m) throw new Error();
    this.p += m[0].length;
    const v = m[1].replace('n', '-');
    return t === 'bool' ? (v === '1' ? 'true' : 'false') : t === 'int' ? v : t === 'unsigned int' ? v + 'u' : t === 'unsigned long' ? v + 'ul' : t === 'long' ? v + 'l' : `(${t})${v}`;
  }
  expr(): string {
    if (++this.depth > 200) throw new Error();
    try {
      if (this.c() === 'L') return this.literal();
      if (this.c() === 'T') return this.tparam();
      if (this.eat('fp')) { const n = this.c() === '_' ? 0 : this.num() + 1; this.eat('_'); return `{parm#${n + 1}}`; }
      if (this.eat('sZ')) return `sizeof...(${this.c() === 'T' ? this.tparam() : this.expr()})`;
      if (this.eat('st')) return `sizeof(${this.type()})`;
      if (this.eat('sz')) return `sizeof(${this.expr()})`;
      if (this.eat('sp')) return `${this.expr()}...`;
      if (this.eat('sr')) { const t = this.type(); return `${t}::${this.unqual('')}`; }
      if (this.eat('cl')) { const f = this.expr(), a: string[] = []; while (!this.eat('E')) a.push(this.expr()); return `${f}(${a.join(', ')})`; }
      if (this.eat('cv')) { const t = this.type(); return `(${t})${this.expr()}`; }
      if (this.eat('dt')) { const a = this.expr(); return `${a}.${this.unqual('')}`; }
      if (this.eat('il')) { const a: string[] = []; while (!this.eat('E')) a.push(this.expr()); return `{${a.join(', ')}}`; }
      if (this.eat('tl')) { const t = this.type(), a: string[] = []; while (!this.eat('E')) a.push(this.expr()); return `${t}{${a.join(', ')}}`; }
      const two = this.s.slice(this.p, this.p + 2), op = OPS[two];
      if (op) {
        this.p += 2;
        if (two === 'qu') { const a = this.expr(), b = this.expr(); return `${a} ? ${b} : ${this.expr()}`; }
        if (['ps', 'ng', 'ad', 'de', 'co', 'nt'].includes(two)) return `${op}${this.expr()}`;
        const a = this.expr();
        return `(${a} ${op} ${this.expr()})`;
      }
      return this.unqual('');
    } finally { this.depth--; }
  }
  type(): string {
    if (++this.depth > 256) throw new Error();
    try {
      const ch = this.c();
      if (ch === undefined) throw new Error();
      if (BT[ch]) { this.p++; return BT[ch]; }
      const two = this.s.slice(this.p, this.p + 2);
      if (DT[two]) { this.p += 2; return DT[two]; }
      let r: string;
      switch (ch) {
        case 'r': case 'V': case 'K': { let q = ''; while ('rVK'.includes(this.c() ?? '#')) { const x = this.s[this.p++]; q += x === 'K' ? ' const' : x === 'V' ? ' volatile' : ' restrict'; } r = this.type() + q; break; }
        case 'P': case 'R': case 'O': { this.p++; const t = this.type(), sfx = ch === 'P' ? '*' : ch === 'R' ? '&' : '&&'; const g = lastGroupAt(t); r = /\(\*?\)|^[^(]* \(\)\(/.test(t) || followedBy(t, /\(/g, /\*\)\(/g, /\S*/y) ? t.replace(/\((\*?)\)/, `($1${sfx})`) : g >= 0 ? `${t.slice(0, g)} (${sfx}) ${t.slice(g + 1)}` : t + sfx; break; }
        case 'F': { this.p++; this.eat('Y'); const ret = this.type(), a: string[] = []; while (!this.eat('E')) { if (this.p >= this.s.length) throw new Error(); if (this.eat('R') && this.c() === 'E') continue; a.push(this.type()); } r = `${ret} ()(${a.length === 1 && a[0] === 'void' ? '' : a.join(', ')})`; break; }
        case 'A': { this.p++; let n = ''; if (this.c() !== '_') n = /\d/.test(this.c()) ? String(this.num()) : this.expr(); this.eat('_'); r = `${this.type()} [${n}]`; break; }
        case 'M': { this.p++; const c = this.type(), m = this.type(); r = m.includes('()(') ? m.replace('()', `(${c}::*)`) : `${m} ${c}::*`; break; }
        case 'D':
          if (two === 'Dp') { this.p += 2; r = this.type() + (this.tplCtx ? '...' : ''); break; }
          if (two === 'Dt' || two === 'DT') { this.p += 2; const e = this.expr(); this.eat('E'); r = `decltype(${e})`; break; }
          if (two === 'Do') { this.p += 2; const t = this.type(); return t + ' noexcept'; }
          if (two === 'Dv') { this.p += 2; const n = this.num(); this.eat('_'); r = `${this.type()} __vector(${n})`; break; }
          if (two === 'DF') { this.p += 2; const n = this.num(); this.eat('_'); return `_Float${n}`; }
          if (two === 'DB' || two === 'DU') { this.p += 2; const n = this.num(); this.eat('_'); return `${two === 'DU' ? 'unsigned ' : ''}_BitInt(${n})`; }
          throw new Error();
        case 'T': if (/[sue]/.test(this.c(1) ?? '')) { this.p += 2; return this.name().name; } r = this.tparam(); if (this.c() === 'I') { this.subs.push(r); r += this.tplArgs(); } break;
        case 'u': { this.p++; const n = this.num(); r = this.s.slice(this.p, this.p + n); this.p += n; break; }
        case 'U': { this.p++; const n = this.num(), q = this.s.slice(this.p, this.p + n); this.p += n; r = `${this.type()} ${q}`; break; }
        case 'C': case 'G': this.p++; r = `${this.type()} ${ch === 'C' ? '_Complex' : '_Imaginary'}`; break;
        case 'S': if (this.c(1) !== 't') { const t = this.sub(); if (this.c() === 'I') { r = t + this.tplArgs(); break; } return t; } r = this.clsName(); break;
        default: r = this.clsName(); if (r === '') throw new Error();
      }
      this.subs.push(r);
      return r;
    } finally { this.depth--; }
  }
  clsName(): string { const n = this.name(); return n.name; }
}

// ---------- MSVC ----------
class Msvc {
  s: string; p = 0; names: string[] = []; types: string[] = []; depth = 0;
  constructor(s: string) { this.s = s; }
  c() { return this.s[this.p]; }
  eat(x: string) { if (this.s.startsWith(x, this.p)) { this.p += x.length; return true; } return false; }
  top(): string | null {
    if (this.s.startsWith('??@')) return null;
    if (this.s.startsWith('?A0x')) return null;
    if (this.s.startsWith('.?A')) return this.s;
    this.p = 1;
    if (this.eat('?_C@')) return '`string literal`';
    const name = this.qname();
    const ch = this.c();
    if (ch === undefined) return name;
    if (ch >= '0' && ch <= '4') { this.p++; const t = this.type(); this.cv(); return `${t} ${name}`; }
    if (ch === '6' || ch === '7') { this.p++; this.cv(); if (this.c() !== '@') { const f = this.qscope(); return `${name}{for \`${f}'}`; } return name; }
    if (ch === '8' || ch === '9') return name;
    if (ch === '$') return name;
    const acc = ch.charCodeAt(0) - 65;
    if (acc < 0 || acc > 25) return name;
    this.p++;
    const member = acc < 24, stat = member && (acc & 7) >= 2 && (acc & 7) <= 3, virt = member && (acc & 7) >= 4 && (acc & 7) <= 5;
    const A = ['private', 'protected', 'public'][acc >> 3];
    if (member && (acc & 7) >= 6) this.numv();
    let thisCv = '';
    if (member && !stat) { while (this.c() === 'E' || this.c() === 'I' || this.c() === 'F') this.p++; if (this.c() === 'G') { this.p++; thisCv = ' &'; } else if (this.c() === 'H') { this.p++; thisCv = ' &&'; } thisCv = this.cv() + thisCv; }
    const { text, ret, conv } = this.func();
    return `${member ? `${A}: ${stat ? 'static ' : virt ? 'virtual ' : ''}` : ''}${ret ? ret + ' ' : ''}${conv} ${name}(${text})${thisCv}`.replace(/operator cast/, `operator ${ret}`);
  }
  func(): { text: string; ret: string; conv: string } {
    const CC: Record<string, string> = { A: '__cdecl', B: '__cdecl', C: '__pascal', E: '__thiscall', G: '__stdcall', I: '__fastcall', M: '__clrcall', O: '__eabi', Q: '__vectorcall', S: '__swiftcall', U: '__preserve_most' };
    const conv = CC[this.s[this.p++]] ?? '';
    let ret = '';
    if (this.c() === '@') this.p++; else { if (this.eat('?')) this.cv(); ret = this.type(); }
    const a: string[] = [];
    if (this.eat('X')) return { text: 'void', ret, conv };
    while (this.p < this.s.length && this.c() !== '@' && this.c() !== 'Z') a.push(this.arg());
    if (this.eat('Z')) { if (a.length && this.s[this.p - 2] !== '@') a.push('...'); else if (a.length) { /* throw specification */ } }
    else this.eat('@');
    return { text: a.join(', '), ret, conv };
  }
  arg(): string {
    const ch = this.c();
    if (ch >= '0' && ch <= '9') { this.p++; const t = this.types[Number(ch)]; if (!t) throw new Error(); return t; }
    const st = this.p, t = this.type();
    if (this.p - st > 1 && this.types.length < 10) this.types.push(t);
    return t;
  }
  cv(): string { const m: Record<string, string> = { A: '', B: ' const', C: ' volatile', D: ' const volatile', Q: '', R: ' const', S: ' volatile', T: ' const volatile' }; let pre = ''; while (this.c() === 'E' || this.c() === 'F' || this.c() === 'I') { this.p++; pre += ''; } const r = m[this.c()]; if (r !== undefined) { this.p++; return r; } return ''; }
  numv(): number { let neg = false; if (this.eat('?')) neg = true; const ch = this.c(); if (ch >= '0' && ch <= '9') { this.p++; return (Number(ch) + 1) * (neg ? -1 : 1); } let v = 0; while (this.c() >= 'A' && this.c() <= 'P') v = v * 16 + this.s.charCodeAt(this.p++) - 65; this.eat('@'); return neg ? -v : v; }
  type(): string {
    if (++this.depth > 200) throw new Error();
    try {
      const ch = this.s[this.p++];
      const B: Record<string, string> = { C: 'signed char', D: 'char', E: 'unsigned char', F: 'short', G: 'unsigned short', H: 'int', I: 'unsigned int', J: 'long', K: 'unsigned long', M: 'float', N: 'double', O: 'long double', X: 'void', Z: '...' };
      if (B[ch]) return B[ch];
      switch (ch) {
        case '_': { const d = this.s[this.p++]; const X: Record<string, string> = { D: '__int8', E: 'unsigned __int8', F: '__int16', G: 'unsigned __int16', H: '__int32', I: 'unsigned __int32', J: '__int64', K: 'unsigned __int64', L: '__int128', M: 'unsigned __int128', N: 'bool', S: 'char16_t', U: 'char32_t', Q: 'char8_t', W: 'wchar_t', P: 'auto', T: 'decltype(auto)' }; if (X[d]) return X[d]; if (d === 'O') return this.type() + '[]'; throw new Error(); }
        case 'T': return `union ${this.qscope()}`;
        case 'U': return `struct ${this.qscope()}`;
        case 'V': return `class ${this.qscope()}`;
        case 'W': this.p++; return `enum ${this.qscope()}`;
        case 'P': case 'Q': case 'R': case 'S': return this.ptr('*', ch);
        case 'A': return this.ptr('&', 'P');
        case 'B': return this.ptr('& volatile', 'P');
        case 'Y': { const n = this.numv(), d: number[] = []; for (let i = 0; i < n && i < 32; i++) d.push(this.numv()); return `${this.type()}${d.map((x) => `[${x}]`).join('')}`; }
        case '?': { const q = this.cv(); return this.type() + q; }
        case '$':
          if (this.eat('$A')) { if (this.eat('6') || this.eat('8@@')) { const f = this.func(); return `${f.ret} ${f.conv}(${f.text})`; } }
          if (this.eat('$B')) return this.type();
          if (this.eat('$C')) { const q = this.cv(); return this.type() + q; }
          if (this.eat('$Q')) return this.ptr('&&', 'P');
          if (this.eat('$R')) return this.ptr('&& volatile', 'P');
          if (this.eat('$T')) return 'std::nullptr_t';
          if (this.eat('$V') || this.eat('$Z') || this.eat('S')) return '';
          if (this.eat('0')) return String(this.numv());
          if (this.eat('1') || this.eat('H')) { if (this.eat('?')) { const m = new Msvc('?' + this.s.slice(this.p)); const r = m.top(); this.p += m.p - 1; return '&' + r; } return '0'; }
          if (this.eat('M')) { this.type(); return this.tplArg(); }
          throw new Error();
        default:
          if (ch >= '0' && ch <= '9') { const t = this.types[Number(ch)]; if (t) return t; }
          throw new Error();
      }
    } finally { this.depth--; }
  }
  ptr(sfx: string, k: string): string {
    const self = k === 'Q' ? ' const' : k === 'R' ? ' volatile' : k === 'S' ? ' const volatile' : '';
    while (this.c() === 'E' || this.c() === 'I' || this.c() === 'F') this.p++;
    if (this.c() === '6' || this.c() === '7') { this.p++; const f = this.func(); return `${f.ret} (${f.conv} ${sfx}${self})(${f.text})`; }
    if (this.c() === '8') { this.p++; const cl = this.qscope(); while (this.c() === 'E') this.p++; const q = this.cv(), f = this.func(); return `${f.ret} (${f.conv} ${cl}::${sfx}${self})(${f.text})${q}`; }
    const m = /[QRST]/.test(this.c() ?? '');
    const q = this.cv();
    if (m) { const cl = this.qscope(); return `${this.type()}${q} ${cl}::${sfx}${self}`; }
    const t = this.type();
    // Array type: the declarator goes before the dimensions, from the first "[" of the last line (what /(\[.*)$/
    // finds, without rescanning from each "["); without one, the type is written as it is
    const dims = t.endsWith(']') ? t.indexOf('[', /(?<!.).*$/.exec(t)!.index) : -1;
    return dims >= 0 ? `${t.slice(0, dims)} (${sfx})${t.slice(dims)}` : `${t}${q} ${sfx}${self}`;
  }
  tplArg(): string { return this.type(); }
  /** Full qualified name, operators included. */
  qname(): string {
    let special = '';
    let ctor = 0;
    if (this.c() === '?' && this.s[this.p + 1] !== '$') {
      this.p++;
      const M: Record<string, string> = { 2: 'operator new', 3: 'operator delete', 4: 'operator=', 5: 'operator>>', 6: 'operator<<', 7: 'operator!', 8: 'operator==', 9: 'operator!=', A: 'operator[]', B: 'operator cast', C: 'operator->', D: 'operator*', E: 'operator++', F: 'operator--', G: 'operator-', H: 'operator+', I: 'operator&', J: 'operator->*', K: 'operator/', L: 'operator%', M: 'operator<', N: 'operator<=', O: 'operator>', P: 'operator>=', Q: 'operator,', R: 'operator()', S: 'operator~', T: 'operator^', U: 'operator|', V: 'operator&&', W: 'operator||', X: 'operator*=', Y: 'operator+=', Z: 'operator-=' };
      const U: Record<string, string> = { 0: 'operator/=', 1: 'operator%=', 2: 'operator>>=', 3: 'operator<<=', 4: 'operator&=', 5: 'operator|=', 6: 'operator^=', 7: "`vftable'", 8: "`vbtable'", 9: "`vcall'", A: "`typeof'", B: "`local static guard'", D: "`vbase destructor'", E: "`vector deleting destructor'", F: "`default constructor closure'", G: "`scalar deleting destructor'", H: "`vector constructor iterator'", I: "`vector destructor iterator'", J: "`vector vbase constructor iterator'", K: "`virtual displacement map'", L: "`eh vector constructor iterator'", M: "`eh vector destructor iterator'", O: "`copy constructor closure'", S: "`local vftable'", T: "`local vftable constructor closure'", U: 'operator new[]', V: 'operator delete[]', X: "`placement delete closure'", Y: "`placement delete[] closure'" };
      const d = this.s[this.p++];
      if (d === '0') ctor = 1; else if (d === '1') ctor = 2;
      else if (d === '_') {
        const e = this.s[this.p++];
        if (e === 'R') { const k = this.s[this.p++]; if (k === '0') { const t = this.type(); special = `\`RTTI Type Descriptor' (${t})`; return this.c() === '@' ? special : special; } special = ["`RTTI Type Descriptor'", "`RTTI Base Class Descriptor'", "`RTTI Base Class Array'", "`RTTI Class Hierarchy Descriptor'", "`RTTI Complete Object Locator'"][Number(k)]; if (k === '1') for (let i = 0; i < 4; i++) this.numv(); }
        else if (e === '_') { const g = this.s[this.p++]; special = { E: "`dynamic initializer'", F: "`dynamic atexit destructor'", J: "`local static thread guard'", K: 'operator""', L: 'operator co_await', M: 'operator<=>' }[g as 'E'] ?? ''; if (g === 'E' || g === 'F') { const inner = this.c() === '?' ? (() => { const m = new Msvc(this.s.slice(this.p)); const r = m.top(); this.p += m.p; return r; })() : this.qscope(); return `${special} for '${inner}'`; } if (g === 'K') special += this.frag(); }
        else special = U[e] ?? '';
      } else special = M[d] ?? '';
      if (!special && !ctor) throw new Error();
    } else special = this.frag();
    const scope = this.scopeParts();
    if (ctor) special = (ctor === 2 ? '~' : '') + (scope[0] ?? '').replace(/<.*/, '');
    return [...scope.reverse(), special].join('::');
  }
  qscope(): string { const f = this.frag(); return [...this.scopeParts().reverse(), f].join('::'); }
  scopeParts(): string[] {
    const out: string[] = [];
    while (this.c() !== '@') {
      if (this.p >= this.s.length) throw new Error();
      if (this.c() === '?') {
        const n = this.s[this.p + 1];
        if (n === '$') { out.push(this.frag()); continue; }
        if (n === 'A') { const e = this.s.indexOf('@', this.p); this.names.push(this.s.slice(this.p, e)); this.p = e + 1; out.push("`anonymous namespace'"); continue; }
        if (n === '?') { this.p += 1; const m = new Msvc(this.s.slice(this.p)); const r = m.top(); this.p += m.p; out.push(`\`${r}'`); continue; }
        this.p++;
        out.push(`\`${this.numv()}'`);
        continue;
      }
      out.push(this.frag());
    }
    this.p++;
    return out;
  }
  frag(): string {
    const ch = this.c();
    if (ch >= '0' && ch <= '9') { this.p++; const n = this.names[Number(ch)]; if (n === undefined) throw new Error(); return n; }
    if (this.eat('?$')) {
      const sn = this.names, st = this.types;
      this.names = []; this.types = [];
      const n = this.c() === '?' ? (() => { const q = this.s[this.p + 1]; this.p += 2; return `operator ${q}`; })() : this.frag();
      const a: string[] = [];
      while (this.c() !== '@') { if (this.p >= this.s.length) throw new Error(); const t = this.arg(); if (t) a.push(t); }
      this.p++;
      this.names = sn; this.types = st;
      const r = `${n}<${a.join(', ')}>`;
      if (this.names.length < 10) this.names.push(r);
      return r;
    }
    const e = this.s.indexOf('@', this.p);
    if (e < 0) throw new Error();
    const n = this.s.slice(this.p, e);
    if (!n || !/^[\w$.<>~-]+$/.test(n)) throw new Error();
    this.p = e + 1;
    if (this.names.length < 10 && !this.names.includes(n)) this.names.push(n);
    return n;
  }
}
