// The C library as the emulator gives it to a program that imports it: formatted output with every conversion, numbers
// read from text, strings, wide strings and the math library. Exact where C is exact (decimal output is rounded from the
// binary value, ties to even); the math functions are computed in double precision.
import type { Emulator } from './emulator.ts';
import { double, single, type Kind, type Num } from './floats.ts';
import { exponent, fma, mantissa, narrow, toFloat, whole } from './simd.ts';

/** Gives the next argument of a variable list. */
export type Next = (k: Kind) => bigint;
const TEN = (n: number) => 10n ** BigInt(n);
/** Nearest integer to a/b, ties to even. */
const ratio = (a: bigint, b: bigint): bigint => { const q = a / b, r = a % b * 2n; return r > b || r === b && q & 1n ? q + 1n : q; };
/** x · 10^n as a rounded integer, from the exact value of x. */
function scaled(x: number, n: number): bigint { let [m, e] = mantissa(x), d = 1n; if (n >= 0) m *= TEN(n); else d = TEN(-n); return e >= 0 ? ratio(m << BigInt(e), d) : ratio(m, d << BigInt(-e)); }
const point = (s: string, p: number, alt: boolean) => (p ? `${s.slice(0, -p)}.${s.slice(-p)}` : s + (alt ? '.' : ''));
const fixedText = (x: number, p: number, alt = false) => point(scaled(x, p).toString().padStart(p + 1, '0'), p, alt);
/** Digits (p + 1 of them) and decimal exponent of a number, rounded once. */
function digits(x: number, p: number): [string, number] {
  if (!x) return ['0'.repeat(p + 1), 0]; let k = Math.floor(Math.log10(x)); if (!Number.isFinite(k)) k = -324;
  // The logarithm may be one off near a power of ten
  for (let i = 0; i < 4; i++) { const n = scaled(x, p - k), s = n.toString(); if (s.length === p + 1) return [s, k]; if (s.length > p + 1) { if (n === TEN(p + 1) && scaled(x, p - k - 1).toString().length === p + 1) return [scaled(x, p - k - 1).toString(), k + 1]; k++; } else k--; }
  return [scaled(x, p - k).toString().slice(0, p + 1), k];
}
const power = (k: number) => `${k < 0 ? '-' : '+'}${String(Math.abs(k)).padStart(2, '0')}`;
function hexText(x: number, p: number | undefined, alt: boolean): string {
  if (!x) return `0x0${p ? '.' + '0'.repeat(p) : alt ? '.' : ''}p+0`; let [m, e] = mantissa(x); while (!(m >> 52n)) { m <<= 1n; e--; } let k = e + 52, f = m & (1n << 52n) - 1n, lead = 1n;
  if (p !== undefined && p < 13) { const d = 1n << BigInt(4 * (13 - p)); m = ratio(m, d) * d; lead = m >> 52n; f = m & (1n << 52n) - 1n; }
  let s = f.toString(16).padStart(13, '0'); s = p === undefined ? s.replace(/0+$/, '') : s.slice(0, p).padEnd(p, '0'); return `0x${lead}${s || alt ? '.' + s : ''}p${k < 0 ? '-' : '+'}${Math.abs(k)}`;
}
/** A floating-point number as C writes it. */
export function floatText(x: number, conv: string, prec: number | undefined, alt = false): string {
  const low = conv.toLowerCase(); let s: string;
  if (Number.isNaN(x)) s = 'nan'; else if (!Number.isFinite(x)) s = 'inf'; else {
    x = Math.abs(x); const p = prec ?? 6;
    if (low === 'f') s = fixedText(x, p, alt); else if (low === 'e') { const [d, k] = digits(x, p); s = `${point(d, p, alt)}e${power(k)}`; } else if (low === 'a') s = hexText(x, prec, alt);
    else { const P = p || 1, [d, k] = digits(x, P - 1); const plain = k < P && k >= -4; s = plain ? fixedText(x, P - 1 - k, alt) : point(d, P - 1, alt); if (!alt && s.includes('.')) s = s.replace(/\.?0+$/, ''); if (!plain) s += `e${power(k)}`; }
  }
  return conv === low ? s : s.toUpperCase();
}

const FORMAT = /%([-+ #0']*)(\*|\d+)?(?:\.(\*|-?\d+)?)?(hh|h|ll|l|q|j|z|t|L|I64|I32|I|w)?([diouxXbBcCsSpnmeEfFgGaA%])/g;
/** printf: `text` reads a string of the program (wide or not, at most `max` characters), `write` stores the count of %n. */
export function format(f: string, next: Next, o: { psize: number; windows: boolean; int: number; long: number; double: number; wide?: boolean; text: (a: bigint, wide: boolean, max?: number) => string; write: (a: bigint, size: number, v: number) => void }): string {
  let out = '', at = 0; const int: Kind = { size: o.int, float: false }, asInt = (v: bigint) => Number(BigInt.asIntN(o.int * 8, v));
  for (const m of f.matchAll(FORMAT)) {
    out += f.slice(at, m.index); at = m.index + m[0].length; let [, flags, w, p, len, c] = m; if (c === '%') { out += '%'; continue; }
    let width = w === '*' ? asInt(next(int)) : Number(w ?? 0); if (width < 0) { flags += '-'; width = -width; }
    let prec: number | undefined = m[0].includes('.') ? p === '*' ? asInt(next(int)) : Number(p ?? 0) : undefined; if (prec !== undefined && prec < 0) prec = undefined;
    const size = len === 'll' || len === 'q' || len === 'j' || len === 'I64' || len === 'L' && !/[aefg]/i.test(c) ? 8 : len === 'z' || len === 't' || len === 'I' ? o.psize : len === 'l' ? o.long : len === 'I32' ? 4 : o.int, narrowed = len === 'hh' ? 8 : len === 'h' ? 16 : size * 8, left = flags.includes('-'), alt = flags.includes('#');
    let sign = '', body = '', zero = flags.includes('0') && !left;
    if (/[aefg]/i.test(c)) { const x = toFloat(next({ size: o.double, float: true }), o.double); sign = Object.is(x, -0) || x < 0 ? '-' : flags.includes('+') ? '+' : flags.includes(' ') ? ' ' : ''; body = floatText(x, c, prec, alt); if (!Number.isFinite(x)) zero = false; if (/^0x/i.test(body)) { sign += body.slice(0, 2); body = body.slice(2); } }
    else if (c === 'c' || c === 'C') { body = String.fromCharCode(Number(next(int) & (len === 'l' || c === 'C' || o.wide ? 0xffffn : 0xffn))); zero = false; }
    else if (c === 's' || c === 'S') { const wide = c === 'S' || len === 'l' || (!!o.wide && o.windows && len !== 'h'), a = next({ size: o.psize, float: false }); body = a ? o.text(a, wide, prec) : '(null)'.slice(0, prec); zero = false; }
    else if (c === 'm') { body = 'Success'; zero = false; }
    else if (c === 'n') { o.write(next({ size: o.psize, float: false }), len === 'hh' ? 1 : len === 'h' ? 2 : size, out.length); continue; }
    else {
      const raw = next({ size: c === 'p' ? o.psize : size, float: false });
      if (c === 'd' || c === 'i') { const v = BigInt.asIntN(narrowed, raw); sign = v < 0n ? '-' : flags.includes('+') ? '+' : flags.includes(' ') ? ' ' : ''; body = (v < 0n ? -v : v).toString(); }
      else {
        const v = BigInt.asUintN(c === 'p' ? o.psize * 8 : narrowed, raw), base = c === 'o' ? 8 : c === 'u' ? 10 : /b/i.test(c) ? 2 : 16; body = v.toString(base); if (c === 'X') body = body.toUpperCase();
        if (c === 'p') { if (o.windows) body = body.toUpperCase().padStart(o.psize * 2, '0'); else if (v) sign = '0x'; else body = '(nil)'; } else if (alt && v) sign = base === 16 ? '0' + c : base === 2 ? '0' + c : ''; if (alt && base === 8 && body[0] !== '0') body = '0' + body;
      }
      if (prec !== undefined) { body = prec === 0 && body === '0' && !(alt && c === 'o') ? '' : body.padStart(prec, '0'); zero = false; }
    }
    const room = width - sign.length - body.length; out += left ? sign + body + ' '.repeat(Math.max(0, room)) : zero ? sign + '0'.repeat(Math.max(0, room)) + body : ' '.repeat(Math.max(0, room)) + sign + body;
  }
  return out + f.slice(at);
}

/** Number at the start of a text, as strtod reads it: value and length read (0: none). */
export function readFloat(s: string): [number, number] {
  const lead = /^[\s]*/.exec(s)![0].length, t = s.slice(lead); let m = /^([+-]?)(inf(inity)?|nan(\(\w*\))?)/i.exec(t); if (m) return [(m[1] === '-' ? -1 : 1) * (/^i/i.test(m[2]) ? Infinity : NaN), lead + m[0].length];
  if ((m = /^([+-]?)0x([0-9a-f]*)(?:\.([0-9a-f]*))?(?:p([+-]?\d+))?/i.exec(t)) && (m[2] || m[3])) { const d = m[2] + (m[3] ?? ''), v = BigInt('0x' + d), e = Number(m[4] ?? 0) - 4 * (m[3]?.length ?? 0); let x = 0; if (v) { const z = v.toString(2).length, drop = Math.max(0, z - 53, -1074 - e); x = Number(ratio(v, 1n << BigInt(drop))) * 2 ** Math.max(-1000, e + drop) * 2 ** Math.min(0, e + drop + 1000); } return [m[1] === '-' ? -x : x, lead + m[0].length]; }
  return (m = /^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?/i.exec(t)) ? [Number(m[0]), lead + m[0].length] : [0, 0];
}
/** Integer at the start of a text in a base (0: from its prefix): value, length read. */
export function readInt(s: string, base: number): [bigint, number] {
  const m = /^\s*([+-]?)/.exec(s)!; let at = m[0].length, b = base; if ((b === 0 || b === 16) && /^0x[0-9a-f]/i.test(s.slice(at))) { at += 2; b = 16; } else if (b === 0) b = s[at] === '0' ? 8 : 10;
  let v = 0n, n = 0; for (; at + n < s.length; n++) { const c = s.charCodeAt(at + n), d = c >= 48 && c <= 57 ? c - 48 : (c | 32) >= 97 && (c | 32) <= 122 ? (c | 32) - 87 : 99; if (d >= b) break; v = v * BigInt(b) + BigInt(d); }
  return n ? [m[1] === '-' ? -v : v, at + n] : [0n, 0];
}

/** Functions of one number. */
const ONE: Record<string, (x: number) => number> = {
  sin: Math.sin, cos: Math.cos, tan: Math.tan, asin: Math.asin, acos: Math.acos, atan: Math.atan, sinh: Math.sinh, cosh: Math.cosh, tanh: Math.tanh, asinh: Math.asinh, acosh: Math.acosh, atanh: Math.atanh, exp: Math.exp, exp2: (x) => 2 ** x, exp10: (x) => 10 ** x, pow10: (x) => 10 ** x, expm1: Math.expm1,
  log: Math.log, log2: Math.log2, log10: Math.log10, log1p: Math.log1p, sqrt: Math.sqrt, cbrt: Math.cbrt, floor: Math.floor, ceil: Math.ceil, trunc: Math.trunc, round: (x) => (Number.isFinite(x) ? Math.sign(x) * Math.floor(Math.abs(x)) + (Math.abs(x) - Math.floor(Math.abs(x)) >= 0.5 ? Math.sign(x) : 0) || x * 0 : x), rint: (x) => whole(x), nearbyint: (x) => whole(x), roundeven: (x) => whole(x), fabs: Math.abs,
  logb: (x) => (x ? Number.isFinite(x) ? exponent(x) : x * x : -Infinity), significand: (x) => (x && Number.isFinite(x) ? x * 2 ** -exponent(x) : x),
};
const next1 = (x: number, y: number, w: number): number => { if (Number.isNaN(x) || Number.isNaN(y)) return NaN; if (x === y) return y; const m = w === 4 ? 2 ** -149 : 2 ** -1074; if (!x) return y > 0 ? m : -m; const b = new DataView(new ArrayBuffer(8)), up = (y > x) === (x > 0) ? 1 : -1; if (w === 4) { b.setFloat32(0, x); b.setInt32(0, b.getInt32(0) + up); return b.getFloat32(0); } b.setFloat64(0, x); b.setBigInt64(0, b.getBigInt64(0) + BigInt(up)); return b.getFloat64(0); };
/** Functions of two numbers. */
const TWO: Record<string, (x: number, y: number, w: number) => number> = {
  pow: (x, y) => (x === 1 || (x === -1 && !Number.isFinite(y) && !Number.isNaN(y)) ? 1 : x ** y), atan2: Math.atan2, fmod: (x, y) => x % y, hypot: Math.hypot, copysign: (x, y) => (Object.is(y, -0) || y < 0 ? -Math.abs(x) : Math.abs(x)), fmax: (x, y) => (Number.isNaN(x) ? y : Number.isNaN(y) ? x : Math.max(x, y)), fmin: (x, y) => (Number.isNaN(x) ? y : Number.isNaN(y) ? x : Math.min(x, y)), fdim: (x, y) => (x > y ? x - y : Number.isNaN(x) || Number.isNaN(y) ? NaN : 0), nextafter: next1, nexttoward: next1,
  remainder: (x, y) => { if (!y || !Number.isFinite(x) || Number.isNaN(y)) return NaN; if (!Number.isFinite(y)) return x; const a = Math.abs(y); let r = Math.abs(x) % a, q = 0; const [m, e] = mantissa(Math.abs(x)), [n, g] = mantissa(a), k = Math.min(e, g); q = Number((m << BigInt(e - k)) / (n << BigInt(g - k)) & 1n); if (r > a - r || r === a - r && q) r -= a; return x < 0 ? -r : r || (Object.is(x, -0) ? -0 : r); },
};
const D: Kind = { size: 8, float: true }, S: Kind = { size: 4, float: true }, scale = (x: number, n: number) => { n = Math.max(-2200, Math.min(2200, n)); if (!x || !Number.isFinite(x)) return x; const [m, e] = mantissa(Math.abs(x)), k = e + n, z = m.toString(2).length, s = x < 0 ? -1 : 1; if (k + z > 1024) return s * Infinity; const drop = Math.max(0, z - 53, -1074 - k); return drop > z + 1 ? s * 0 : s * Number(ratio(m, 1n << BigInt(drop))) * 2 ** Math.max(-1000, k + drop) * 2 ** Math.min(0, k + drop + 1000); };
/** The math library; null when the name is not one of its functions. */
function math(e: Emulator, name: string): bigint | Num | null {
  const m = /^(?:builtin_)?([a-z][a-z0-9]*?)(_finite)?$/.exec(name); if (!m) return null; let n = m[1], w = 8; const known = (x: string) => x in ONE || x in TWO || /^(ldexp|scalbn|scalbln|frexp|modf|fma|ll?r(ound|int)|ilogb|sincos|isnan|isinf|finite|isfinite|signbit|remquo)$/.test(x);
  if (!known(n)) { if (n.endsWith('f') && known(n.slice(0, -1))) { n = n.slice(0, -1); w = 4; } else return null; }
  const F: Kind = w === 4 || e.dbl === 4 ? S : D, I: Kind = { size: e.int, float: false }, P: Kind = { size: e.p.psize, float: false }, give = (x: number): Num => (F === S ? single(narrow(x, 4)) : double(x)), num = (v: bigint) => toFloat(v, F.size), to = (a: bigint, x: number) => { e.store(e.at(a), F.size, give(x).bits); };
  if (n in ONE) return give(ONE[n](num(e.take([F])[0]))); if (n in TWO) { const [a, b] = e.take([F, F]); return give(TWO[n](num(a), num(b), w)); }
  switch (n) {
    case 'fma': { const [a, b, c] = e.take([F, F, F]); return give(fma(num(a), num(b), num(c), w)); }
    case 'ldexp': case 'scalbn': case 'scalbln': { const [a, k] = e.take([F, n === 'scalbln' ? { size: e.long, float: false } : I]); return give(scale(num(a), Number(BigInt.asIntN((n === 'scalbln' ? e.long : e.int) * 8, k)))); }
    case 'frexp': { const [a, q] = e.take([F, P]), x = num(a), k = x && Number.isFinite(x) ? exponent(x) + 1 : 0; e.store(e.at(q), e.int, BigInt(k)); return give(scale(x, -k)); }
    case 'modf': { const [a, q] = e.take([F, P]), x = num(a), t = Math.trunc(x); to(q, t); return give(Number.isFinite(x) ? (x - t || (Object.is(x, -0) || x < 0 ? -0 : 0)) : Number.isNaN(x) ? x : x < 0 ? -0 : 0); }
    case 'sincos': { const [a, s, c] = e.take([F, P, P]); to(s, Math.sin(num(a))); to(c, Math.cos(num(a))); return 0n; }
    case 'remquo': { const [a, b, q] = e.take([F, F, P]), x = num(a), y = num(b), r = TWO.remainder(x, y, w); e.store(e.at(q), 4, BigInt.asUintN(32, BigInt(Number.isFinite(r) && y && Number.isFinite(y) ? Math.round((x - r) / y) % 8 : 0))); return give(r); }
    case 'ilogb': { const x = num(e.take([F])[0]); return BigInt.asUintN(64, BigInt(x ? Number.isFinite(x) ? exponent(x) : 0x7fffffff : -0x7fffffff)); }
    case 'isnan': return Number.isNaN(num(e.take([F])[0])) ? 1n : 0n; case 'isinf': { const x = num(e.take([F])[0]); return Math.abs(x) === Infinity ? BigInt.asUintN(64, x > 0 ? 1n : -1n) : 0n; } case 'finite': case 'isfinite': return Number.isFinite(num(e.take([F])[0])) ? 1n : 0n; case 'signbit': return e.take([F])[0] >> BigInt(8 * F.size - 1);
    default: { const x = num(e.take([F])[0]), r = n.endsWith('int') ? whole(x) : ONE.round(x), size = n.startsWith('ll') ? 8 : e.long; return { size, float: false, bits: BigInt.asUintN(size * 8, Number.isFinite(r) ? BigInt(r) : -1n << BigInt(size * 8 - 1)) }; }
  }
}

/** A function of the C library, by its name without its leading underscores; undefined when it is not known. */
export function libc(e: Emulator, name: string): bigint | Num | undefined {
  const p = e.p, W = p.psize, A = (i: number) => e.at(e.arg(i)), N = (i: number) => Number(BigInt.asUintN(32, e.arg(i))), I = (i: number) => Number(BigInt.asIntN(32, e.arg(i))), str = (i: number) => Buffer.from(e.bytesAt(A(i))), ptr = (i: number, k: number) => e.arg(i) + BigInt(k), cmp = (k: number) => BigInt.asUintN(64, BigInt(Math.sign(k))), num = (x: number, short = false): Num => (short || e.dbl === 4 ? single(narrow(x, 4)) : double(x)), put = (a: number, b: Uint8Array | string, z = 1) => e.writeBytes(a, Uint8Array.from([...(typeof b === 'string' ? Buffer.from(b, 'latin1') : b), ...new Array(z).fill(0)]));
  const w = p.os === 'windows' || p.os === 'efi' ? 2 : 4, wide = (a: number, max = 1 << 20) => { const l: number[] = []; for (let i = 0; i < max; i++) { const c = Number(e.load(a + i * w, w)); if (!c) break; l.push(c); } return l; }, putWide = (a: number, l: number[], z = 1) => [...l, ...new Array(z).fill(0)].forEach((c, i) => e.store(a + i * w, w, BigInt(c)));
  // Formatted output: the named arguments before the format, whether the text goes to memory and with which size, wide or not
  let m: RegExpExecArray | null = /^(?:mingw_|isoc99_|isoc23_)?(v?)(as|sn|s|f|d|w|fw|sw|snw)?printf(_chk|_s|_unlocked)?$/.exec(name), form: { fmt: number; list: number; to: number; size: number; wide: boolean } | null = null;
  if (m) { const [, v, kind = '', suffix] = m, sized = kind === 'sn' || kind === 'snw' || kind === 'sw' || suffix === '_s' && kind === 's', fmt = (/^(f|d|fw|as)$/.test(kind) ? 1 : /^s/.test(kind) ? (sized ? 2 : 1) : 0) + (suffix === '_chk' ? (/^s/.test(kind) ? 2 : 1) : 0); form = { fmt, list: v ? fmt + 1 : -1, to: kind === 'as' ? -2 : /^s/.test(kind) ? 0 : -1, size: sized ? 1 : -1, wide: kind.endsWith('w') }; }
  // user32, then the functions of the universal C runtime, whose options take 8 bytes
  else if ((m = /^w(v?)sprintf([AW])$/.exec(name))) form = { fmt: 1, list: m[1] ? 2 : -1, to: 0, size: -1, wide: m[2] === 'W' };
  else if ((m = /^stdio_common_v(f|fw|s|sw|sn|snw)printf(_s|_p)?$/.exec(name))) { const o = W === 8 ? 1 : 2, max = m[2] === '_s' && m[1].startsWith('sn') ? 1 : 0, mem = m[1].startsWith('s'), fmt = o + (mem ? 2 + max : 1); form = { fmt, list: fmt + 2, to: mem ? o : -1, size: mem ? o + 1 : -1, wide: m[1].endsWith('w') }; }
  if (form) {
    const { fmt, list, to, size, wide: isWide } = form, named = list < 0 ? e.take(Array.from({ length: fmt + 1 }, () => ({ size: 0, float: false })), fmt + 1) : Array.from({ length: list + 1 }, (_, i) => e.arg(i)), next = list < 0 ? e.rest(fmt + 1) : e.list(named[list]); if (!next) return undefined;
    // Narrow text is kept as bytes, wide text as characters
    const bytes = (a: bigint, max?: number) => Buffer.from(e.bytesAt(e.at(a), max)), chars = (l: number[]) => String.fromCodePoint(...l.map((c) => (c > 0x10ffff ? 0xfffd : c))), text = (a: bigint, x: boolean, max?: number) => (isWide ? (x ? chars(wide(e.at(a), max)) : bytes(a, max).toString('utf8')) : x ? Buffer.from(chars(wide(e.at(a), max))).toString('latin1') : bytes(a, max).toString('latin1'));
    const s = format(isWide ? chars(wide(e.at(named[fmt]))) : bytes(named[fmt]).toString('latin1'), next, { psize: W, windows: w === 2, int: e.int, long: e.long, double: e.dbl, wide: isWide, text, write: (a, z, k) => e.store(e.at(a), z, BigInt(k)) }), units = isWide ? (w === 2 ? Array.from({ length: s.length }, (_, i) => s.charCodeAt(i)) : [...s].map((c) => c.codePointAt(0)!)) : [...Buffer.from(s, 'latin1')], room = size < 0 ? Infinity : Number(BigInt.asUintN(32, named[size]));
    if (to === -1) e.out += isWide ? s : Buffer.from(s, 'latin1').toString('utf8'); else if (to === -2) { const a = e.alloc(units.length + 1); put(e.dataAt(a), Uint8Array.from(units)); e.store(e.at(named[0]), W, p.va(a)); } else if (room && named[to]) { const l = units.slice(0, room - 1); if (isWide) putWide(e.at(named[to]), l); else put(e.at(named[to]), Uint8Array.from(l)); }
    return BigInt(units.length);
  }
  switch (name.replace(/_chk$/, '')) {
    case 'atof': return num(readFloat(str(0).toString('latin1'))[0]); case 'strtod': case 'strtof': case 'strtold': { const [x, n] = readFloat(str(0).toString('latin1')); if (e.arg(1)) e.store(A(1), W, ptr(0, n)); return num(x, name === 'strtof'); }
    case 'strtol': case 'strtoul': case 'strtoll': case 'strtoull': case 'strtoimax': case 'strtoumax': case 'strtoi64': case 'strtoui64': case 'isoc23_strtol': case 'isoc23_strtoul': case 'isoc23_strtoll': case 'isoc23_strtoull': {
      const [x, n] = readInt(str(0).toString('latin1'), N(2)), size = /ll|max|i64/.test(name) ? 8 : e.long, bits = BigInt(size * 8), signed = !/toul|toui|toum/.test(name), top = 1n << bits - (signed ? 1n : 0n); if (e.arg(1)) e.store(A(1), W, ptr(0, n)); return { size, float: false, bits: BigInt.asUintN(size * 8, x >= top ? top - 1n : x < (signed ? -top : 1n - top) ? (signed ? -top : top - 1n) : x) }; }
    case 'atoll': case 'atoi64': return { size: 8, float: false, bits: BigInt.asUintN(64, readInt(str(0).toString('latin1'), 10)[0]) };
    case 'labs': case 'llabs': case 'imaxabs': { const size = name === 'labs' ? e.long : 8, v = BigInt.asIntN(size * 8, e.take([{ size, float: false }])[0]); return { size, float: false, bits: v < 0n ? -v : v }; }
    case 'mempcpy': if (N(2)) e.writeBytes(A(0), e.readBytes(A(1), N(2))); return ptr(0, N(2));
    case 'memccpy': { const b = e.readBytes(A(1), N(3)), k = b.indexOf(N(2) & 255); e.writeBytes(A(0), k < 0 ? b : b.subarray(0, k + 1)); return k < 0 ? 0n : ptr(0, k + 1); }
    case 'memrchr': { const k = e.readBytes(A(0), N(2)).lastIndexOf(N(1) & 255); return k < 0 ? 0n : ptr(0, k); } case 'rawmemchr': { let k = 0; while (e.readBytes(A(0) + k, 1)[0] !== (N(1) & 255) && k < 1 << 20) k++; return ptr(0, k); }
    case 'memmem': { const k = Buffer.from(e.readBytes(A(0), N(1))).indexOf(Buffer.from(e.readBytes(A(2), N(3)))); return k < 0 ? 0n : ptr(0, k); }
    case 'stpcpy': { const s = str(1); put(A(0), s); return ptr(0, s.length); } case 'stpncpy': { const s = str(1).subarray(0, N(2)); put(A(0), s, N(2) - s.length); return ptr(0, s.length); }
    case 'strncat': { const d = str(0).length, s = str(1).subarray(0, N(2)); put(A(0) + d, s); return e.arg(0); }
    case 'strlcpy': case 'strscpy': { const s = str(1), n = N(2); if (n) put(A(0), s.subarray(0, n - 1)); return BigInt(s.length); } case 'strlcat': { const d = str(0).length, s = str(1), n = N(2); if (n > d) put(A(0) + d, s.subarray(0, n - d - 1)); return BigInt(Math.min(d, n) + s.length); }
    case 'strcpy_s': { put(A(0), str(2).subarray(0, Math.max(0, N(1) - 1))); return 0n; } case 'strcat_s': { const d = str(0).length; put(A(0) + d, str(2).subarray(0, Math.max(0, N(1) - d - 1))); return 0n; } case 'strncpy_s': { put(A(0), str(2).subarray(0, Math.min(N(3), Math.max(0, N(1) - 1)))); return 0n; }
    case 'strnlen': case 'strnlen_s': { const b = Buffer.from(e.bytesAt(A(0), N(1))); return BigInt(b.length); } case 'strndup': { const s = str(0).subarray(0, N(1)), a = e.alloc(s.length + 1); put(e.dataAt(a), s); return p.va(a); }
    case 'strspn': { const s = str(0), k = str(1); let n = 0; while (n < s.length && k.includes(s[n])) n++; return BigInt(n); } case 'strcspn': { const s = str(0), k = str(1); let n = 0; while (n < s.length && !k.includes(s[n])) n++; return BigInt(n); } case 'strpbrk': { const s = str(0), k = str(1), n = s.findIndex((x) => k.includes(x)); return n < 0 ? 0n : ptr(0, n); } case 'strchrnul': { const s = str(0), n = s.indexOf(N(1) & 255); return ptr(0, n < 0 ? s.length : n); }
    case 'strncasecmp': case 'strnicmp': return cmp(Buffer.compare(Buffer.from(str(0).subarray(0, N(2)).toString('latin1').toLowerCase(), 'latin1'), Buffer.from(str(1).subarray(0, N(2)).toString('latin1').toLowerCase(), 'latin1'))); case 'strcasestr': case 'StrStrIA': { const k = str(0).toString('latin1').toLowerCase().indexOf(str(1).toString('latin1').toLowerCase()); return k < 0 ? 0n : ptr(0, k); }
    case 'strtok': case 'strtok_r': case 'strtok_s': case 'strsep': {
      // The rest of the text is kept where the caller says, or in the emulator
      const own = name === 'strtok', sep = name === 'strsep', slot = sep ? 0 : own ? -1 : 2, set = str(1), kept = slot < 0 ? e.token : e.load(A(slot), W), from = sep || !e.arg(0) ? kept : e.arg(0), keep = (v: bigint) => { if (slot < 0) e.token = v; else e.store(A(slot), W, v); }; if (!from) return 0n;
      const s = Buffer.from(e.bytesAt(e.at(from))); let i = 0; if (!sep) while (i < s.length && set.includes(s[i])) i++; if (!sep && i === s.length) { keep(own || name === 'strtok_s' ? 0n : from + BigInt(i)); return 0n; } let k = i; while (k < s.length && !set.includes(s[k])) k++;
      if (k < s.length) { e.writeBytes(e.at(from) + k, Uint8Array.of(0)); keep(from + BigInt(k + 1)); } else keep(sep || own ? 0n : from + BigInt(k)); return from + BigInt(i); }
    case 'strrev': { const s = str(0); put(A(0), s.reverse()); return e.arg(0); } case 'strlwr': case 'CharLowerA': { put(A(0), str(0).toString('latin1').toLowerCase()); return e.arg(0); } case 'strupr': case 'CharUpperA': { put(A(0), str(0).toString('latin1').toUpperCase()); return e.arg(0); }
    case 'itoa': case 'ltoa': { const b = N(2) || 10, v = I(0); put(A(1), b === 10 ? String(v) : (v >>> 0).toString(b)); return e.arg(1); } case 'ultoa': put(A(1), N(0).toString(N(2) || 10)); return e.arg(1);
    case 'isgraph': return N(0) > 32 && N(0) < 127 ? 1n : 0n; case 'iscntrl': return N(0) < 32 || N(0) === 127 ? 1n : 0n; case 'isblank': return N(0) === 32 || N(0) === 9 ? 1n : 0n; case 'isascii': return N(0) < 128 ? 1n : 0n; case 'toascii': return BigInt(N(0) & 127); case 'ispunct': return N(0) > 32 && N(0) < 127 && !/\w/.test(String.fromCharCode(N(0))) || N(0) === 95 ? 1n : 0n;
    case 'wcscpy': case 'lstrcpyW': putWide(A(0), wide(A(1))); return e.arg(0); case 'wcscat': case 'lstrcatW': putWide(A(0) + wide(A(0)).length * w, wide(A(1))); return e.arg(0); case 'wcsncpy': { const s = wide(A(1), N(2)); putWide(A(0), s, N(2) - s.length); return e.arg(0); } case 'wcsdup': { const s = wide(A(0)), a = e.alloc((s.length + 1) * w); putWide(e.dataAt(a), s); return p.va(a); }
    case 'wcscmp': case 'lstrcmpW': case 'wcsicmp': case 'lstrcmpiW': case 'wcsncmp': case 'wcsnicmp': { const f = (i: number) => { const l = wide(A(i), /wcsn/.test(name) ? N(2) : undefined); return /i(cmp|W)$|icmp$/.test(name) ? l.map((c) => (c >= 65 && c <= 90 ? c + 32 : c)) : l; }, x = f(0), y = f(1); for (let i = 0; ; i++) if (x[i] !== y[i] || x[i] === undefined) return cmp((x[i] ?? 0) - (y[i] ?? 0)); }
    case 'wcschr': case 'wcsrchr': { const s = [...wide(A(0)), 0], k = name === 'wcschr' ? s.indexOf(N(1) & (w === 2 ? 0xffff : -1) >>> 0) : s.lastIndexOf(N(1) & (w === 2 ? 0xffff : -1) >>> 0); return k < 0 ? 0n : ptr(0, k * w); } case 'wmemcpy': case 'wmemmove': if (N(2)) e.writeBytes(A(0), e.readBytes(A(1), N(2) * w)); return e.arg(0);
    case 'mbstowcs': { const s = [...str(1).toString('utf8')].map((c) => c.codePointAt(0)!), n = N(2); if (e.arg(0)) putWide(A(0), s.slice(0, n), s.length < n ? 1 : 0); return BigInt(Math.min(s.length, e.arg(0) ? n : s.length)); } case 'wcstombs': { const b = Buffer.from(String.fromCodePoint(...wide(A(1))), 'utf8'), n = N(2); if (e.arg(0)) put(A(0), b.subarray(0, n), b.length < n ? 1 : 0); return BigInt(b.length); }
    case 'MultiByteToWideChar': { const n = I(3), raw = n < 0 ? Buffer.concat([str(2), Buffer.alloc(1)]) : Buffer.from(e.readBytes(A(2), n)), t = raw.toString(N(0) === 65001 ? 'utf8' : 'latin1'), l = [...Array(t.length).keys()].map((i) => t.charCodeAt(i)), room = N(5); if (!room) return BigInt(l.length); if (l.length > room) return 0n; putWide(A(4), l, 0); return BigInt(l.length); }
    case 'WideCharToMultiByte': { const n = I(3), l = n < 0 ? [...wide(A(2)), 0] : Array.from({ length: n }, (_, i) => Number(e.load(A(2) + 2 * i, 2))), b = Buffer.from(String.fromCharCode(...l), N(0) === 65001 ? 'utf8' : 'latin1'), room = N(5); if (!room) return BigInt(b.length); if (b.length > room) return 0n; put(A(4), b, 0); return BigInt(b.length); }
    case 'fputs': case 'fputs_unlocked': e.out += e.cstr(A(0)); return 1n; case 'fputc': case 'putc': case 'IO_putc': e.out += String.fromCharCode(N(0) & 255); return e.arg(0); case 'fwrite': case 'fwrite_unlocked': { const n = N(1) * N(2); if (n) e.out += Buffer.from(e.readBytes(A(0), Math.min(n, 1 << 20))).toString('latin1'); return BigInt(N(2)); }
    case 'htonl': case 'ntohl': return p.arch.le ? BigInt(Buffer.from(Uint32Array.of(N(0)).buffer).readUInt32BE(0)) : BigInt(N(0)); case 'htons': case 'ntohs': return p.arch.le ? BigInt((N(0) & 255) << 8 | N(0) >> 8 & 255) : BigInt(N(0) & 0xffff);
  }
  return math(e, name) ?? undefined;
}
