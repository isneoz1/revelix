// The functions of the mathematics library, computed with whole numbers of as many bits as it takes to know how the result
// rounds, then rounded once in the format and the direction asked for. Every value is a whole number of units of 2^-P;
// a computation says how far off it can be, and is done again with twice as many bits when the two ends round apart.
// Results that are exact, or fall halfway between two numbers, are found apart: no precision would settle them.
import { bitLength, DZ, type Format, inf, NV, parts, root, type SoftFloat, zero } from './softfp.ts';

const B = BigInt, one = (P: number): bigint => 1n << B(P), abs = (v: bigint): bigint => (v < 0n ? -v : v);
/** v × 2^n, rounded down. */
const by = (v: bigint, n: number): bigint => (n >= 0 ? v << B(n) : v >> B(-n));
/** A finite number other than zero: m × 2^e, its sign. */
interface Real { s: boolean; m: bigint; e: number }
/** Exponent of the first bit of a number. */
const top = (x: Real): number => x.e + bitLength(x.m) - 1;
/** A number in units of 2^-P. */
const fix = (x: Real, P: number): bigint => { const v = by(x.m, x.e + P); return x.s ? -v : v; };
/** Bits a computation may be off by. */
const G = 34;

// ---------------------------------------------------------------------------------------------- constants
const kept = new Map<string, { P: number; v: bigint }>();
function constant(name: string, P: number, make: (P: number) => bigint): bigint {
  let c = kept.get(name); if (!c || c.P < P) { const Q = Math.max(512, Math.ceil(P * 1.5)); kept.set(name, c = { P: Q, v: make(Q + 40) >> 40n }); } return c.v >> B(c.P - P);
}
/** Arc tangent (or hyperbolic arc tangent) of 1/n. */
function inverse(n: number, P: number, hyperbolic: boolean): bigint { const q = B(n * n); let t = one(P) / B(n), s = t; for (let k = 3, odd = true; t; k += 2, odd = !odd) { t /= q; const u = t / B(k); s += hyperbolic || !odd ? u : -u; } return s; }
const pi = (P: number): bigint => constant('pi', P, (Q) => 16n * inverse(5, Q, false) - 4n * inverse(239, Q, false));
const ln2 = (P: number): bigint => constant('ln2', P, (Q) => 18n * inverse(26, Q, true) - 2n * inverse(4801, Q, true) + 8n * inverse(8749, Q, true));
const ln10 = (P: number): bigint => constant('ln10', P, (Q) => 46n * inverse(31, Q, true) + 34n * inverse(49, Q, true) + 20n * inverse(161, Q, true));
/** The constant of Euler, by the method of Brent and McMillan. */
const euler = (P: number): bigint => constant('euler', P, (Q) => {
  const n = Math.ceil(Q * 0.18) + 4, W = Q + Math.ceil(n * 3) + 40, n2 = B(n) * B(n); let a = -ln(B(n), 0, W), b = one(W), u = a, v = b;
  for (let k = 1n; b > 0n || a; k++) { b = b * n2 / (k * k); a = (a * n2 / k + b) / k; u += a; v += b; if (!b && abs(a) < 2n) break; } return (u << B(W)) / v >> B(W - Q);
});
/** π as the x87 knows it: 66 bits. */
const PI66 = 0xc90fdaa22168c234cn;
export const x87pi = (P: number): bigint => by(PI66, P - 66);

// ---------------------------------------------------------------------------------------------- elementary functions
/** e^(v / 2^P): m / 2^P × 2^k. */
function exp(v: bigint, P: number): [bigint, number] {
  const s = Math.max(4, Math.floor(Math.sqrt(P) / 2)), W = P + 48 + 2 * s, x = v << B(W - P), l = ln2(W), q = ((x << 1n) / l + (v < 0n ? -1n : 1n)) / 2n, r = (x - q * l) >> B(s);
  let t = one(W), sum = t; for (let k = 1n; ; k++) { t = (t * r >> B(W)) / k; if (!t || t === -1n) break; sum += t; } for (let i = 0; i < s; i++) sum = sum * sum >> B(W);
  return [sum >> B(W - P), Number(q)];
}
/** Logarithm of m × 2^e, in units of 2^-P. */
function ln(m: bigint, e: number, P: number): bigint {
  const n = bitLength(m), s = Math.max(3, Math.floor(Math.sqrt(P) / 3)), W = P + 40 + 2 * s; let k = e + n, u = by(m, W - n); if (u * 10n < one(W) * 7n) { u = by(m, W - n + 1); k--; }
  for (let i = 0; i < s; i++) u = root(u << B(W)); const z = ((u - one(W)) << B(W)) / (u + one(W)), z2 = z * z >> B(W); let t = z, sum = z; for (let i = 3n; ; i += 2n) { t = t * z2 >> B(W); if (!t || t === -1n) break; sum += t / i; }
  return ((sum << B(s + 1)) + B(k) * ln2(W)) >> B(W - P);
}
/** Sine and cosine of a small angle. */
function circle(r: bigint, P: number): [bigint, bigint] {
  const W = P + 24, x = r << 24n, x2 = x * x >> B(W); let t = x, s = x, u = one(W), c = u; for (let k = 1; ; k++) { u = -(u * x2 >> B(W)) / B((2 * k - 1) * 2 * k); t = -(t * x2 >> B(W)) / B(2 * k * (2 * k + 1)); if (abs(u) < 2n && abs(t) < 2n) break; c += u; s += t; } return [s >> 24n, c >> 24n];
}
/** Quarter turns in an angle, and what is left, at most an eighth of a turn. */
function turn(x: Real, P: number, p = pi): [number, bigint] {
  const Q = P + Math.max(0, top(x)) + 8, v = fix(x, Q), q = p(Q), n = ((v << 2n) / q + (v < 0n ? -1n : 1n)) / 2n; return [Number(BigInt.asUintN(2, n)), ((v << 1n) - n * q) >> B(Q - P + 1)];
}
function sincos(x: Real, P: number, p = pi): [bigint, bigint] { const [n, r] = turn(x, P, p), [s, c] = circle(r, P); return n === 0 ? [s, c] : n === 1 ? [c, -s] : n === 2 ? [-s, -c] : [-c, s]; }
/** Angle of the point (x, y), both positive or zero. */
function angle(y: bigint, x: bigint, P: number): bigint {
  if (y > x) return (pi(P + 2) >> 3n) - angle(x, y, P); const W = P + 32, u = one(W); let t = (y << B(W)) / x; for (let i = 0; i < 5; i++) t = (t << B(W)) / (u + root((u << B(W)) + t * t));
  const t2 = t * t >> B(W); let sum = t; for (let k = 3n, odd = true; ; k += 2n, odd = !odd) { t = t * t2 >> B(W); if (!t) break; sum += odd ? -(t / k) : t / k; } return sum >> 27n;
}

// ---------------------------------------------------------------------------------------------- gamma
const bernoulli: [bigint, bigint][] = [];
/** Numbers of Bernoulli of even rank, from B2 on, from the tangent numbers. */
function even(n: number): [bigint, bigint][] {
  if (bernoulli.length < n) {
    n = Math.max(32, n * 2); const t: bigint[] = [0n, 1n]; for (let k = 2; k <= n; k++) t[k] = B(k - 1) * t[k - 1]; for (let k = 2; k <= n; k++) for (let j = k; j <= n; j++) t[j] = B(j - k) * t[j - 1] + B(j - k + 2) * t[j];
    bernoulli.length = 0; for (let k = 1; k <= n; k++) { const f = one(2 * k); bernoulli.push([(k & 1 ? 1n : -1n) * B(2 * k) * t[k], f * (f - 1n)]); }
  }
  return bernoulli;
}
/** Logarithm of the gamma function of a positive number, in units of 2^-P. */
function lnGamma(x: Real, P: number): bigint {
  const t = Math.max(0, top(x)), W = P + 2 * t + 40, least = B(Math.ceil(W / 6) + 8), u = one(W); let v = fix(x, W), m = 1n, e = 0;
  // Moved up to where the series of Stirling is precise enough; the first factor keeps all its bits
  for (let first = true; v < least * u; first = false, v += u) { if (first) { m = x.m; e = x.e; } else { m *= v; e -= W; } const n = bitLength(m) - W - 8; if (n > 0) { m >>= B(n); e += n; } }
  const l = ln(v, -W, W); let sum = (((v - (u >> 1n)) * l) >> B(W)) - v + (ln(pi(W + 1), -W, W) >> 1n);
  const r = (u << B(W)) / v, r2 = r * r >> B(W); let q = r, n = 16, list = even(n); for (let k = 1; ; k++) { if (k > n) list = even(n *= 2); const [a, b] = list[k - 1], d = q * a / (b * B(2 * k * (2 * k - 1))); if (abs(d) < 2n) break; sum += d; q = q * r2 >> B(W); }
  return (sum - (m === 1n && !e ? 0n : ln(m, e, W))) >> B(W - P);
}
/** Sine of π times a number that is not whole, without its sign: the distance to the nearest whole number first. */
const sinPi = (x: Real, P: number): bigint => { const Q = Math.max(P + 8, -x.e), v = by(x.m, x.e + Q), f = v & one(Q) - 1n, d = f >> B(Q - 1) ? one(Q) - f : f; return circle((d * pi(Q)) >> B(2 * Q - P), P)[0]; };

// ---------------------------------------------------------------------------------------------- error function, functions of Bessel
/** Error function of a positive number, in units of 2^-P. */
function erf(x: Real, P: number): bigint {
  const W = P + 40, X = fix(x, W), x2 = X * X >> B(W); let t = X, sum = X; for (let k = 3n; ; k += 2n) { t = (t * x2 >> B(W - 1)) / k; if (!t) break; sum += t; }
  const [m, k] = exp(-(X * X >> B(W)), W); return by((sum << 1n) * m / root(pi(W) << B(W)), k - (W - P));
}
/** Series of the functions of Bessel for large arguments: the factors of the cosine and of the sine; null when they do not get small enough. */
function hankel(n: number, x: Real, W: number): [bigint, bigint] | null {
  const X = fix(x, W) << 3n, n4 = 4n * B(n) * B(n); let t = one(W), p = t, q = 0n, last = t; for (let k = 1; ; k++) { t = ((t * (n4 - B((2 * k - 1) ** 2)) / B(k)) << B(W)) / X; const a = abs(t); if (a < 2n) return [p, q]; if (a >= last && k > n) return null; last = a; if (k & 1) q += k & 2 ? -t : t; else p += k & 2 ? -t : t; }
}
/** J (or Y) of order n of a large positive number. */
function wave(n: number, x: Real, P: number, second: boolean): bigint | null {
  const W = P + 40, h = hankel(n, x, W); if (!h) return null; const [s, c] = sincos(x, W), half = root(one(2 * W - 1));
  // sine and cosine of x − (2n + 1) π / 4
  let u = (s - c) * half >> B(W), v = (s + c) * half >> B(W); for (let i = 0; i < (n & 3); i++) [u, v] = [-v, u];
  return (second ? h[0] * u + h[1] * v : h[0] * v - h[1] * u) * root((one(3 * W + 1) / (pi(W) * fix(x, W))) << B(W)) >> B(3 * W - P);
}
/** J of order n, by its series. */
function first(n: number, x: Real, P: number): bigint {
  const X = fix(x, P + 40), W = P + 40 + Math.ceil(1.45 * Number(X >> B(P + 40))) + 16, H = fix(x, W) >> 1n, h2 = H * H >> B(W); let t = one(W); for (let k = 1n; k <= B(n); k++) { t = (t * H >> B(W)) / k; if (!t) return 0n; }
  let sum = t; for (let k = 1; ; k++) { t = -(t * h2 >> B(W)) / (B(k) * B(n + k)); if (abs(t) < 2n) break; sum += t; } return sum >> B(W - P);
}
/** Y of order 0 and 1, by their series. */
function second(x: Real, P: number): [bigint, bigint] {
  const X = fix(x, P + 40), W = P + 40 + Math.ceil(1.45 * Number(X >> B(P + 40))) + 16 + Math.max(0, -2 * top(x)), H = fix(x, W) >> 1n, h2 = H * H >> B(W), p = pi(W), l = ln(x.m, x.e - 1, W), g = euler(W);
  let t = one(W), u = H, h = 0n, j0 = t, j1 = u, a = 0n, b = (u * (one(W) - 2n * g)) >> B(W);
  for (let k = 1; ; k++) { t = -(t * h2 >> B(W)) / B(k * k); u = -(u * h2 >> B(W)) / B(k * (k + 1)); if (abs(t) < 2n && abs(u) < 2n) break; h += one(W) / B(k); const h1 = h + one(W) / B(k + 1); j0 += t; j1 += u; a -= t * h >> B(W); b += u * (h + h1 - 2n * g) >> B(W); }
  const y0 = (((l + g) * j0 >> B(W)) + a << B(W + 1)) / p, y1 = -(one(2 * W) / (H * 1n) << B(W)) / p + ((l * j1 >> B(W - 1)) - b << B(W)) / p; return [y0 >> B(W - P), y1 >> B(W - P)];
}

// ---------------------------------------------------------------------------------------------- rounding
type Approx = [bigint, number];
/** Rounds what a computation gives, with as many bits as it takes: the result is v × 2^k, off by less than 2^G units. */
function settle(P0: number, f: (P: number) => Approx, to: Format, mode: number, sf: SoftFloat): bigint {
  for (let P = P0, i = 0; ; P *= 2, i++) {
    const [v, k] = f(P), s = v < 0n, a = abs(v), d = one(G), flags = sf.flags;
    if (a > d) { const lo = sf.round(s, a - d << 1n | 1n, k - 1, to, mode); sf.flags = flags; const hi = sf.round(s, a + d << 1n | 1n, k - 1, to, mode); if (lo === hi) return hi; sf.flags = flags; }
    if (i > 7 || P > 100_000) return sf.round(s, a << 1n | 1n, k - 1, to, mode);
  }
}
/** A number moved away from zero (or toward it) by less than anything the format can tell. */
const near = (x: Real, away: boolean, to: Format, mode: number, sf: SoftFloat): bigint => sf.round(x.s, (x.m << B(to.p + 4)) + (away ? 1n : -1n), x.e - to.p - 4, to, mode);
/** What does not fit: greater, or smaller, than every number. */
const huge = (s: boolean, to: Format, mode: number, sf: SoftFloat) => sf.round(s, 1n, to.max + 8, to, mode), tiny = (s: boolean, to: Format, mode: number, sf: SoftFloat) => sf.round(s, 1n, to.min - to.p - 8, to, mode);
/** Whole cube root (or root of rank n), rounded down. */
function rootOf(v: bigint, n: number): bigint { if (v < 2n) return v; const N = B(n); let x = one(Math.ceil(bitLength(v) / n)); for (;;) { const y = ((N - 1n) * x + v / x ** (N - 1n)) / N; if (y >= x) return x; x = y; } }

// ---------------------------------------------------------------------------------------------- the functions
/** One argument; those of the standard of 2024 included. */
const SINGLE = new Set('sin cos tan asin acos atan sinh cosh tanh asinh acosh atanh exp exp2 exp10 pow10 expm1 exp2m1 exp10m1 log log2 log10 log1p logp1 log2p1 log10p1 cbrt rsqrt erf erfc tgamma lgamma gamma j0 j1 y0 y1 sinpi cospi tanpi asinpi acospi atanpi'.split(' '));
const PAIR = new Set('pow powr atan2 atan2pi hypot ylog2 ylog2p1'.split(' ')), RANKED = new Set('jn yn pown rootn compoundn'.split(' '));
/** How many numbers a function takes, and whether it takes a whole number too: before (jn, yn) or after. */
export const shape = (n: string): { numbers: number; rank?: 'before' | 'after' } | null => (SINGLE.has(n) ? { numbers: 1 } : PAIR.has(n) ? { numbers: 2 } : RANKED.has(n) ? { numbers: 1, rank: /^[jy]n$/.test(n) ? 'before' : 'after' } : null);

export interface Asked { /** Format of the arguments. */ from: Format; /** Format of the result. */ to: Format; mode: number; sf: SoftFloat; /** π of the x87 for the reduction of angles. */ short?: boolean; /** Whole number the function takes. */ rank?: number }
/** Result of a function, by its name without prefix or suffix. 'nan': an argument is a NaN; 'invalid': the function has no value there. */
export function real(name: string, args: bigint[], o: Asked): bigint | 'nan' | 'invalid' {
  const { from, to, mode, sf } = o, p = args.map((v) => parts(v, from)), [x, y] = p, n = o.rank ?? 0, base = to.p + G + 24;
  const bad = (): 'invalid' => { sf.flags |= NV; return 'invalid'; }, pole = (s: boolean): bigint => { sf.flags |= DZ; return inf(to, s); }, give = (v: bigint, e: number): bigint => (v ? sf.round(v < 0n, abs(v), e, to, mode) : 0n), same = (): bigint => (x.k === 'inf' ? inf(to, x.s) : x.m ? sf.round(x.s, x.m, x.e, to, mode) : zero(to, x.s));
  const whole = (v: Real) => v.e >= 0 || !(v.m & one(-v.e) - 1n), odd = (v: Real) => (v.e > 0 ? false : (v.m >> B(-v.e) & 1n) === 1n), num = x.k === 'num', nought = num && !x.m, t = nought ? -1 : top(x), low = Math.max(0, -t);
  const run = (P: number, f: (P: number) => Approx) => settle(P, f, to, mode, sf), fixed = (extra: number, f: (P: number) => bigint) => run(base + extra, (P) => [f(P), -P]), tell = (up: boolean) => near(x, up, to, mode, sf), square = 2 * t < -(to.p + 4), line = t < -(to.p + 4);
  /** 2^(v / 2^P), for v = w × 2^-P: exponent range checked first. */
  const power = (v: (P: number) => bigint, s = false, minus = 0n): bigint => { const g = Number(v(8)) / 256; if (g > to.max * 0.6931471805599453 + 40) return huge(s, to, mode, sf); if (g < (to.min - to.p) * 0.6931471805599453 - 40) return minus ? near({ s: !s, m: 1n, e: 0 }, false, to, mode, sf) : tiny(s, to, mode, sf); return run(base, (P) => { const [m, k] = exp(v(P + 4), P + 4), r = minus ? m - by(one(P + 4), -k) : m; return [s ? -r : r, k - P - 4]; }); };
  if (p.some((v) => v.k === 'nan') && !(name === 'pow' && (y.k !== 'nan' && y.k === 'num' && !y.m || x.k === 'num' && !x.s && x.m && x.e + bitLength(x.m) - 1 === 0 && !(x.m & x.m - 1n))) && !(name === 'hypot' && p.some((v) => v.k === 'inf')) && !(name === 'pown' && !n) && !(name === 'compoundn' && !n)) { if (p.some((v) => v.sig)) sf.flags |= NV; return 'nan'; }
  switch (name) {
    case 'sin': case 'tan': case 'cos': {
      if (!num) return bad(); if (nought) return name === 'cos' ? give(1n, 0) : same(); const P = o.short ? x87pi : pi; if (square && name !== 'cos') return tell(name === 'tan');
      if (square) return near({ s: false, m: 1n, e: 0 }, false, to, mode, sf); return run(base + low, (Q) => { const [s, c] = sincos(x, Q, P); return name === 'sin' ? [s, -Q] : name === 'cos' ? [c, -Q] : [(s << B(Q)) / (c || 1n), -Q]; });
    }
    case 'asin': case 'acos': case 'asinpi': case 'acospi': {
      const c = name[1] === 'c', turnpi = name.endsWith('pi'); if (!num || t > 0 || !t && x.m !== one(-x.e)) return bad(); if (nought && !c) return same(); if (c && !t && !x.s) return 0n; if (square && !c && !turnpi) return tell(true);
      if (turnpi && (!t || nought)) return c ? nought ? give(1n, -1) : give(1n, 0) : give(x.s ? -1n : 1n, -1);
      return fixed(low, (P) => { const v = nought ? 0n : fix({ ...x, s: false }, P), s = root((one(P) - v) * (one(P) + v)), a = c ? (x.s ? pi(P) - angle(s, v, P) : angle(s, v, P)) : angle(v, s, P), r = turnpi ? (a << B(P)) / pi(P) : a; return !c && x.s ? -r : r; });
    }
    case 'atan': case 'atanpi': {
      const turnpi = name === 'atanpi'; if (nought) return same(); if (turnpi && !num) return give(x.s ? -1n : 1n, -1); if (turnpi && !t && x.m === one(-x.e)) return give(x.s ? -1n : 1n, -2); if (num && square && !turnpi) return tell(false);
      return fixed(low, (P) => { const a = !num ? pi(P) >> 1n : angle(fix({ ...x, s: false }, P), one(P), P), r = turnpi ? (a << B(P)) / pi(P) : a; return x.s ? -r : r; });
    }
    case 'atan2': case 'atan2pi': {
      // x is the ordinate, y the abscissa
      const turnpi = name === 'atan2pi', part = (a: number, b: number): bigint => (turnpi ? give(x.s ? -B(a) : B(a), -b) : fixed(0, (P) => { const v = pi(P) * B(a) >> B(b); return x.s ? -v : v; }));
      if (nought) return y.s ? part(1, 0) : zero(to, x.s); if (y.k === 'num' && !y.m) return part(1, 1); if (!num) return y.k === 'inf' ? part(y.s ? 3 : 1, 2) : part(1, 1); if (y.k === 'inf') return y.s ? part(1, 0) : zero(to, x.s);
      const u = top(y), d = t - u, e0 = Math.min(x.e, y.e), a = x.m << B(Math.min(x.e - e0, 40_000)), b = y.m << B(Math.min(y.e - e0, 40_000)); if (a === b) return part(y.s ? 3 : 1, 2);
      // a quotient so small that the angle is the quotient itself; elsewhere, so small that the angle is a flat one
      if (d < -(to.p + 8) && y.s) return turnpi ? near({ s: x.s, m: 1n, e: 0 }, false, to, mode, sf) : fixed(0, (P) => (x.s ? -pi(P) : pi(P)));
      if (2 * d < -(to.p + 8) && !y.s && !turnpi) { const k = to.p * 2 + 8 + bitLength(y.m), q = (x.m << B(k)) / y.m; return sf.round(x.s, (q << 8n) - 1n, x.e - y.e - k - 8, to, mode); }
      return fixed(Math.max(0, -d), (P) => { const w = angle(a, b, P), v = y.s ? pi(P) - w : w, r = turnpi ? (v << B(P)) / pi(P) : v; return x.s ? -r : r; });
    }
    case 'sinpi': case 'cospi': case 'tanpi': {
      if (!num) return bad(); const c = name[0] === 'c'; if (nought) return c ? give(1n, 0) : same(); const w = 2; if (whole({ ...x, e: x.e + w })) {
        // quarters of a turn, eighths for the tangent
        const q = Number(BigInt.asUintN(3, by(x.m, x.e + w))), s = q & 1; if (name === 'tanpi') { if (s) return give((q % 4 === 1) !== x.s ? 1n : -1n, 0); if (q % 4 === 2) return pole((q === 6) !== x.s); return zero(to, (q === 4) !== x.s); } if (!s) { const v = (c ? [1, 0, -1, 0] : [0, 1, 0, -1])[q / 2]; return v ? give(B(!c && x.s ? -v : v), 0) : zero(to, !c && x.s); }
      }
      return run(base + low, (P) => { const Q = Math.max(P, -x.e) + 2, v = by(x.m, x.e + Q) & one(Q + 1) - 1n, [s, k] = sincos({ s: false, m: v * pi(P + 8) || 1n, e: -Q - P - 8 }, P), r = name === 'sinpi' ? s : c ? k : (s << B(P)) / (k || 1n); return [!c && x.s ? -r : r, -P]; });
    }
    case 'exp': return !num ? (x.s ? 0n : inf(to)) : nought ? give(1n, 0) : line ? near({ s: false, m: 1n, e: 0 }, !x.s, to, mode, sf) : t > 20 ? (x.s ? tiny : huge)(false, to, mode, sf) : power((P) => fix(x, P));
    case 'exp2': return !num ? (x.s ? 0n : inf(to)) : nought ? give(1n, 0) : line ? near({ s: false, m: 1n, e: 0 }, !x.s, to, mode, sf) : t > 20 ? (x.s ? tiny : huge)(false, to, mode, sf) : whole(x) ? give(1n, Number(fix(x, 0))) : power((P) => fix(x, P + 24) * ln2(P) >> B(P + 24));
    case 'exp10': case 'pow10': return !num ? (x.s ? 0n : inf(to)) : nought ? give(1n, 0) : line ? near({ s: false, m: 1n, e: 0 }, !x.s, to, mode, sf) : t > 20 ? (x.s ? tiny : huge)(false, to, mode, sf) : whole(x) && !x.s && t < 13 ? give(10n ** fix(x, 0), 0) : power((P) => fix(x, P + 24) * ln10(P + 24) >> B(P + 48));
    case 'expm1': case 'exp2m1': case 'exp10m1': {
      if (!num) return x.s ? give(-1n, 0) : inf(to); if (nought) return same(); const l = name === 'expm1' ? null : name === 'exp2m1' ? ln2 : ln10; if (line && !l) return near(x, !x.s, to, mode, sf); if (l && whole(x) && !x.s && t < 15) return give((l === ln2 ? 2n : 10n) ** fix(x, 0) - 1n, 0); if (l === ln2 && whole(x) && t < 15) return give(1n - one(Number(fix({ ...x, s: false }, 0))), Number(fix(x, 0)));
      if (t > 20) return x.s ? near({ s: true, m: 1n, e: 0 }, false, to, mode, sf) : huge(false, to, mode, sf); const v = (P: number) => (l ? fix(x, P + 24) * l(P + 24) >> B(P + 48) : fix(x, P)); return t > 5 ? power(v, false, 1n) : fixed(low, (P) => { const [m, k] = exp(v(P + 8), P + 8); return by(m, k - 8) - one(P); });
    }
    case 'log': case 'log2': case 'log10': {
      if (nought) return pole(true); if (x.s) return bad(); if (!num) return inf(to); if (!t && x.m === one(-x.e)) return 0n; if (name === 'log2' && !(x.m & x.m - 1n)) return give(B(t), 0);
      if (name === 'log10' && t > 0 && whole(x)) { const k = Math.round(t * 0.30103), v = by(x.m, x.e); for (const j of [k - 1, k, k + 1]) if (j > 0 && j < 5000 && 10n ** B(j) === v) return give(B(j), 0); }
      return fixed(0, (P) => { const l = ln(x.m, x.e, P + 8); return name === 'log' ? l >> 8n : (l << B(P)) / (name === 'log2' ? ln2 : ln10)(P + 8); });
    }
    case 'log1p': case 'logp1': case 'log2p1': case 'log10p1': {
      if (nought) return same(); if (!num) return x.s ? bad() : inf(to); if (x.s && (t > 0 || !t && x.m !== one(-x.e))) return bad(); if (x.s && !t) return pole(true); const l = name === 'log2p1' ? ln2 : name === 'log10p1' ? ln10 : null; if (line && !l) return near(x, x.s, to, mode, sf);
      const e = Math.min(0, x.e), v = by(x.m, x.e - e) * (x.s ? -1n : 1n) + one(-e); if (l === ln2 && !(v & v - 1n)) return give(B(bitLength(v) - 1 + e), 0); if (l === ln10 && !x.s && whole(x)) { const k = Math.round((bitLength(v) - 1) * 0.30103); for (const j of [k - 1, k, k + 1]) if (j > 0 && j < 5000 && 10n ** B(j) === v) return give(B(j), 0); }
      return fixed(low, (P) => { const r = ln(v, e, P + 8); return l ? (r << B(P)) / l(P + 8) : r >> 8n; });
    }
    case 'sinh': case 'cosh': {
      const c = name === 'cosh'; if (!num) return inf(to, !c && x.s); if (nought) return c ? give(1n, 0) : same(); if (square) return c ? near({ s: false, m: 1n, e: 0 }, true, to, mode, sf) : tell(true); if (t > 20) return huge(!c && x.s, to, mode, sf);
      const a = { ...x, s: false }, g = Number(fix(a, 8)) / 256; if (g > to.max * 0.6931471805599453 + 40) return huge(!c && x.s, to, mode, sf); return run(base + low, (P) => { const [m, k] = exp(fix(a, P + 8), P + 8), u = (one(2 * P + 16) / m), r = c ? m + by(u, -2 * k) : m - by(u, -2 * k); return [!c && x.s ? -r : r, k - P - 9]; });
    }
    case 'tanh': return !num ? give(x.s ? -1n : 1n, 0) : nought ? same() : square ? tell(false) : t > 14 || Number(fix({ ...x, s: false }, 8)) / 256 > to.p ? near({ s: x.s, m: 1n, e: 0 }, false, to, mode, sf) : fixed(low, (P) => { const [m, k] = exp(fix({ ...x, s: false }, P + 9), P + 8), u = by(one(P + 8), -k), r = ((m - u) << B(P)) / (m + u); return x.s ? -r : r; });
    case 'asinh': return nought || !num ? same() : square ? tell(false) : fixed(low, (P) => { const W = P + 8, v = fix({ ...x, s: false }, W), r = ln(v + root(v * v + one(2 * W)), -W, P); return x.s ? -r : r; });
    case 'acosh': return num && (x.s || nought || t < 0) || x.s ? bad() : !num ? inf(to) : !t && x.m === one(-x.e) ? 0n : fixed(0, (P) => { const W = P + 8, v = fix(x, W); return ln(v + root(v * v - one(2 * W)), -W, P); });
    case 'atanh': return !num || t > 0 || !t && x.m !== one(-x.e) ? bad() : nought ? same() : !t ? pole(x.s) : square ? tell(true) : fixed(low, (P) => { const Q = Math.max(P, -x.e), v = by(x.m, x.e + Q), r = (ln(one(Q) + v, -Q, P + 1) - ln(one(Q) - v, -Q, P + 1)) >> 2n; return x.s ? -r : r; });
    case 'cbrt': case 'rootn': {
      const r = name === 'cbrt' ? 3 : n, k = Math.abs(r); if (!r) return bad(); if (!num) return x.s && !(k & 1) ? bad() : r > 0 ? inf(to, x.s) : zero(to, x.s && !!(k & 1)); if (nought) return r > 0 ? zero(to, x.s && !!(k & 1)) : pole(x.s && !!(k & 1)); if (x.s && !(k & 1)) return bad(); if (k === 1) { if (r > 0) return same(); const j = to.p + 4 + bitLength(x.m), q = one(j) / x.m; return sf.round(x.s, q << 1n | (q * x.m === one(j) ? 0n : 1n), -x.e - j - 1, to, mode); }
      if (k > 64) { const z = ln(x.m, x.e, 80); if (!z) return give(x.s ? -1n : 1n, 0); if (!(x.m & x.m - 1n) && !(t % k)) return give(x.s ? -1n : 1n, t / r); return power((P) => ln(x.m, x.e, P) / B(r), x.s); }
      // whole root of the number, or of its inverse, made long enough
      let v = x.m, e = x.e; if (r < 0) { const j = k * (to.p + 4) + bitLength(v), q = one(j) / v; e = -e - j; v = q * v === one(j) ? q : q << 1n | 1n; if (v !== q) e--; } let j = Math.max(0, k * (to.p + 3) - bitLength(v)); while ((((e - j) % k) + k) % k) j++; v <<= B(j); const q = rootOf(v, k); return sf.round(x.s, q << 1n | (q ** B(k) === v ? 0n : 1n), (e - j) / k - 1, to, mode);
    }
    case 'rsqrt': { if (nought) return pole(x.s); if (x.s) return bad(); if (!num) return 0n; let k = 2 * to.p + 8 + bitLength(x.m); if ((x.e + k) & 1) k++; const v = one(k) / x.m, q = root(v); return sf.round(false, q << 1n | (q * q * x.m === one(k) ? 0n : 1n), -(x.e + k) / 2 - 1, to, mode); }
    case 'hypot': {
      if (!num || y.k !== 'num') { if (p.some((v) => v.sig)) { sf.flags |= NV; return 'nan'; } return inf(to); } if (nought && !y.m) return 0n; if (nought) return sf.round(false, y.m, y.e, to, mode); if (!y.m) return sf.round(false, x.m, x.e, to, mode); const u = top(y), [a, b] = t >= u ? [x, y] : [y, x]; if (Math.abs(t - u) > to.p + 8) return near({ ...a, s: false }, true, to, mode, sf);
      const e = Math.min(a.e, b.e), v = (a.m << B(a.e - e)) ** 2n + (b.m << B(b.e - e)) ** 2n; const k = 2 * Math.max(0, to.p + 4 - (bitLength(v) >> 1)), w = v << B(k), q = root(w); return sf.round(false, q << 1n | (q * q === w ? 0n : 1n), e - k / 2 - 1, to, mode);
    }
    case 'pow': case 'powr': return raise(x, y, name === 'powr');
    case 'pown': return raise(x, parts(sf.fromInt(B(n), WIDE, 0), WIDE), false);
    case 'compoundn': { if (!n) return give(1n, 0); if (num && x.s && (t > 0 || !t && x.m !== one(-x.e)) || !num && x.s) return bad(); if (nought) return give(1n, 0); if (!num) return n > 0 ? inf(to) : 0n; const e = Math.min(0, x.e), v = by(x.m, x.e - e) * (x.s ? -1n : 1n) + one(-e); return v ? raise({ k: 'num', s: false, m: v, e, sig: false }, parts(sf.fromInt(B(n), WIDE, 0), WIDE), false) : n > 0 ? 0n : pole(false); }
    case 'ylog2': case 'ylog2p1': {
      // y × log2(x), y × log2(1 + x): the two instructions of the x87, rounded once
      const more1 = name === 'ylog2p1', least = !t && x.m === one(-x.e), below = more1 ? x.s : t < 0; if (x.s && !nought && (!more1 || !num || t > 0 || !t && !least)) return bad(); const none = y.k === 'num' && !y.m;
      if (more1 ? x.s && least : nought) return none ? bad() : y.k === 'inf' ? inf(to, !y.s) : pole(!y.s); if (!num) return none ? bad() : inf(to, y.s); if (more1 ? nought : least) return y.k === 'inf' ? bad() : zero(to, y.s !== (more1 && x.s)); if (y.k === 'inf') return inf(to, y.s !== below); if (none) return zero(to, y.s !== below);
      const e = more1 ? Math.min(0, x.e) : x.e, v = more1 ? by(x.m, x.e - e) * (x.s ? -1n : 1n) + one(-e) : x.m, n2 = bitLength(y.m); if (!(v & v - 1n)) { const k = bitLength(v) - 1 + e; return sf.round(y.s !== k < 0, y.m * B(Math.abs(k)), y.e, to, mode); }
      return run(base + (more1 ? low : 0), (P) => [((ln(v, e, P + 8) << B(P)) / ln2(P + 8) * (y.s ? -y.m : y.m)) >> B(n2), y.e - P + n2]);
    }
    case 'erf': case 'erfc': {
      const c = name === 'erfc', most = to.p * 0.6931471805599453 + 6; if (!num) return c ? x.s ? give(1n, 1) : 0n : give(x.s ? -1n : 1n, 0); if (nought) return c ? give(1n, 0) : same(); const a = { ...x, s: false }, g = t > 20 ? 1e9 : (Number(fix(a, 40)) / 2 ** 40) ** 2;
      if (c) { if (line) return near({ s: false, m: 1n, e: 0 }, x.s, to, mode, sf); if (x.s) return g > most ? near({ s: false, m: 1n, e: 1 }, false, to, mode, sf) : fixed(0, (P) => one(P) + erf(a, P)); if (g > (to.p - to.min) * 0.6931471805599453 + 10) return tiny(false, to, mode, sf); return fixed(Math.ceil(g * 1.4427) + 8, (P) => one(P) - erf(a, P)); }
      if (g > most) return near({ s: x.s, m: 1n, e: 0 }, false, to, mode, sf); if (square) return run(base, (P) => [(x.s ? -1n : 1n) * ((x.m << B(P)) * one(2 * P + 1) / root(pi(P) << B(P)) >> B(P)) - (x.s ? -1n : 1n), x.e - P]); return fixed(low, (P) => { const r = erf(a, P); return x.s ? -r : r; });
    }
    case 'tgamma': {
      if (!num) return x.s ? bad() : inf(to); if (nought) return pole(x.s); if (whole(x)) { if (x.s) return bad(); if (t > 12) return huge(false, to, mode, sf); let r = 1n; for (let k = 2n, last = fix(x, 0); k < last; k++) r *= k; return give(r, 0); } if (t > 13) return x.s ? tiny(!odd(x), to, mode, sf) : huge(false, to, mode, sf);
      if (t < -(to.p + from.p + 8)) { const j = 2 * to.p + 8 + bitLength(x.m), q = one(j) / x.m; return q * x.m === one(j) ? near({ s: x.s, m: q, e: -x.e - j }, x.s, to, mode, sf) : sf.round(x.s, q << 1n | 1n, -x.e - j - 1, to, mode); }
      if (!x.s) return power((P) => lnGamma(x, P)); const u = more(x), s = !odd(x); return power((P) => ln(pi(P + 8), -P - 8, P) - ln(sinPi(x, P + 16 + Math.max(0, -x.e)), -P - 16 - Math.max(0, -x.e), P) - lnGamma(u, P), s);
    }
    case 'lgamma': case 'gamma': {
      if (!num) return inf(to); if (nought || x.s && whole(x)) return pole(false); if (!x.s && whole(x) && (t === 0 || t === 1 && fix(x, 0) === 2n)) return 0n; if (!x.s && t > to.max - 8) return huge(false, to, mode, sf);
      if (!x.s) return fixed(0, (P) => lnGamma(x, P)); const u = more(x); return fixed(0, (P) => ln(pi(P + 8), -P - 8, P) - ln(sinPi(x, P + 16 + Math.max(0, -x.e)), -P - 16 - Math.max(0, -x.e), P) - lnGamma(u, P));
    }
    case 'j0': case 'j1': case 'jn': case 'y0': case 'y1': case 'yn': {
      let r = name[1] === 'n' ? n : Number(name[1]); const s = r < 0 && !!(r & 1), Y = name[0] === 'y'; r = Math.abs(r); if (Y && nought) return pole(!s); if (Y && x.s) return bad(); if (!num) return zero(to, x.s && !!(r & 1)); if (nought) return r ? zero(to, (x.s && !!(r & 1)) !== s) : give(1n, 0);
      const flip = s !== (x.s && !!(r & 1)), a = { ...x, s: false }, size = Number(fix(a, 32)) / 2 ** 32, sign = (v: bigint) => (flip ? -v : v); if (!Y && !r && square) return near({ s: false, m: 1n, e: 0 }, false, to, mode, sf); if (!Y && r === 1 && square) return near({ s: flip, m: x.m, e: x.e - 1 }, false, to, mode, sf);
      // so small a number, or so high an order, that nothing is left (or everything)
      const g = r ? r * (Math.log(Number(by(x.m, 52 - bitLength(x.m) + 1)) / 2 ** 52) + (t - 1) * Math.LN2) - stirling(r) : 0; if (r > size && g / Math.LN2 < to.min - to.p - 16) return Y ? huge(!s, to, mode, sf) : tiny(flip, to, mode, sf);
      const at = (P: number): bigint => { const wide = size > Math.max(30, 0.4 * P); if (wide && r * r < 2 * size) { const v = wave(r, a, P, Y); if (v !== null) return v; } if (!Y) return wide && r < size ? climb(r, a, P, wave(0, a, P + 64, false), wave(1, a, P + 64, false)) ?? first(r, a, P) : first(r, a, P); const z = wide ? [wave(0, a, P + 64, true), wave(1, a, P + 64, true)] : second(a, P + 64); return climb(r, a, P, z[0], z[1])!; };
      return fixed(Y ? 0 : Math.max(0, Math.ceil(-g / Math.LN2)), (P) => sign(at(P)));
    }
  }
  throw new Error(`unknown function ${name}`);

  /** 1 − x for a negative x. */
  function more(v: Real): Real { const e = Math.min(0, v.e); return { s: false, m: by(v.m, v.e - e) + one(-e), e }; }
  /** From orders 0 and 1 up to order n. */
  function climb(k: number, a: Real, P: number, z0: bigint | null, z1: bigint | null): bigint | null { if (z0 === null || z1 === null) return null; if (!k) return z0 >> 64n; const W = P + 64, X = fix(a, W); let u = z0, v = z1; for (let i = 1; i < k; i++) { [u, v] = [v, ((v * B(2 * i)) << B(W)) / X - u]; if (bitLength(abs(v)) - W > to.max + 200) break; } return v >> 64n; }
  function raise(a: { s: boolean; m: bigint; e: number; k: string; sig: boolean }, b: { s: boolean; m: bigint; e: number; k: string; sig: boolean }, strict: boolean): bigint | 'nan' | 'invalid' {
    const A = a.k === 'num', C = b.k === 'num', z = A && !a.m, u = A && !z ? top(a) : 0, unit = A && !z && !u && a.m === one(-a.e), int = C && (!b.m || whole(b)), o1 = int && !!b.m && odd(b);
    if (strict) { if (a.s && !z) return bad(); if (z && C && !b.m || !A && C && !b.m || unit && !C) return bad(); } else { if (C && !b.m) return give(1n, 0); if (unit && (!a.s || !C)) return give(1n, 0); } if (C && !b.m) return give(1n, 0);
    if (!C) return z || A && u < 0 ? b.s ? inf(to) : 0n : b.s ? 0n : inf(to); const s = a.s && o1;
    if (z) { if (!b.s) return zero(to, s && !strict); return pole(s && !strict); } if (!A) return b.s ? zero(to, s) : inf(to, s); if (a.s && !int) return bad();
    if (unit) return give(s ? -1n : 1n, 0);
    // Exact results: powers of two, whole powers and roots of whole numbers that are not too long
    let m = a.m, e = a.e; while (!(m & 1n)) { if (!(m & 0xffffffffn)) { m >>= 32n; e += 32; } else { m >>= 1n; e++; } } const far = top(b) > 40; if (m === 1n && !far) { const q = B(e) * b.m, w = b.e >= 0 ? q << B(b.e) : q & one(-b.e) - 1n ? null : q >> B(-b.e); if (w !== null) { const k = b.s ? -w : w; return k > B(to.max + 4) ? huge(s, to, mode, sf) : k < B(to.min - to.p - 4) ? tiny(s, to, mode, sf) : give(s ? -1n : 1n, Number(k)); } }
    if (!b.s && !far && m > 1n) { let q = b.m, k = b.e, w = m, f = e; while (!(q & 1n)) { q >>= 1n; k++; } while (k < 0 && !(f & 1)) { const d = root(w); if (d * d !== w) break; w = d; f /= 2; k++; } if (k >= 0 && k < 14) { const j = q << B(k); if (j * B(bitLength(w) - 1) < B(4 * to.p)) return give(s ? -(w ** j) : w ** j, Number(j) * f); } }
    // x so close to 1, or y so small, that the result is next to 1
    const l = ln(a.m, a.e, 64 + to.p * 2), near1 = bitLength(abs(l)) - 64 - to.p * 2 + top(b); if (near1 < -(to.p + 4)) return near({ s, m: 1n, e: 0 }, l > 0n !== b.s, to, mode, sf); if (near1 > 20) return (l > 0n !== b.s ? huge : tiny)(s, to, mode, sf);
    return power((P) => { const W = P + Math.max(0, top(b)) + 24; return fix(b as Real, W) * ln(a.m, a.e, W) >> B(2 * W - P); }, s);
  }
}
/** Whole numbers of 64 bits as they are. */
const WIDE: Format = { w: 16, p: 113, e: 15, min: -16382, max: 16383 };
/** ln n!, near enough to choose a method. */
const stirling = (n: number): number => (n < 2 ? 0 : (n + 0.5) * Math.log(n) - n + 0.919 + 1 / (12 * n));
/** Sign of the gamma function: what lgamma leaves in signgam. */
export function gammaSign(v: bigint, f: Format): number { const x = parts(v, f); if (x.k !== 'num' || !x.s) return 1; if (!x.m) return -1; return x.e >= 0 ? 1 : x.m & one(-x.e) - 1n ? (x.m >> B(-x.e) & 1n ? 1 : -1) : 1; }
/** Logarithms and π as constants of a format, rounded once: what the x87 loads. */
export const known = (name: 'pi' | 'ln2' | 'log2e' | 'log2ten' | 'log10two', to: Format, mode: number, sf: SoftFloat): bigint => settle(to.p + G + 24, (P) => [name === 'pi' ? pi(P) : name === 'ln2' ? ln2(P) : name === 'log2e' ? one(2 * P) / ln2(P) : name === 'log2ten' ? (ln10(P) << B(P)) / ln2(P) : (ln2(P) << B(P)) / ln10(P), -P], to, mode, sf);
