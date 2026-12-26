// MIPS: the instructions of the DSP module (releases 1, 2 and 3, on 32 and on 64 bits), computed under the names that
// the corrected grammar gives them (addq_s_ph, dpaq_s_w_ph, extr_rs_w…), with the fields of DSPControl they read and write.
// Facts of the architecture; no text of another emulator.

/** What an instruction reads and writes besides its operands: DSPControl, the number of its accumulator, a 64-bit processor. */
export interface DspState { ctrl: bigint; ac: number; wide: boolean }
/** Arguments in the order of the p-code (a new accumulator or a new DSPControl is a result like another). */
export type DspRun = (a: bigint[], st: DspState) => bigint;

/** Lanes: width in bits, number. */
const FORM: Record<string, [number, number]> = { qb: [8, 4], ob: [8, 8], ph: [16, 2], qh: [16, 4], w: [32, 1], pw: [32, 2], l: [64, 1] };
const M = (n: number) => (1n << BigInt(n)) - 1n, S = (v: bigint, w: number) => BigInt.asIntN(w, v);
const lane = (v: bigint, w: number, i: number, s = false): bigint => { const x = v >> BigInt(w * i) & M(w); return s ? S(x, w) : x; };
const lanes = (v: bigint, w: number, n: number, s = false): bigint[] => Array.from({ length: n }, (_, i) => lane(v, w, i, s));
const join = (l: bigint[], w: number): bigint => l.reduce((r, x, i) => r | (x & M(w)) << BigInt(w * i), 0n);
const range = (w: number, s: boolean): [bigint, bigint] => (s ? [-(1n << BigInt(w - 1)), M(w - 1)] : [0n, M(w)]);
const clamp = (x: bigint, [lo, hi]: [bigint, bigint]): bigint => (x < lo ? lo : x > hi ? hi : x), inside = (x: bigint, [lo, hi]: [bigint, bigint]) => x >= lo && x <= hi;
/** Sticky overflow flags of DSPControl: 16 + accumulator, 20 sums, 21 products, 22 shifts and precision, 23 extraction. */
const over = (st: DspState, bit: number) => { st.ctrl |= 1n << BigInt(bit); };
/** A result of 32 bits in a register: its sign fills a register of 64 bits. */
const word = (v: bigint, st: DspState): bigint => (st.wide ? BigInt.asUintN(64, S(v, 32)) : v & M(32));
const out = (v: bigint, bits: number, st: DspState) => (bits === 32 ? word(v, st) : v & M(bits));
/** Twice the product of two signed fractions of w bits; −1 × −1 gives the greatest number and sets a flag. */
const fraction = (a: bigint, b: bigint, w: number, st: DspState, flag: number): bigint => { const min = -(1n << BigInt(w - 1)); if (a === min && b === min) { over(st, flag); return M(2 * w - 1); } return 2n * a * b; };
/** An accumulator of 64 bits (HI and LO of 32 bits each, held with their signs in 64-bit registers). */
const acc = (v: bigint, st: DspState): bigint => (st.wide ? S((v >> 64n & M(32)) << 32n | v & M(32), 64) : S(v, 64));
const back = (v: bigint, st: DspState): bigint => (st.wide ? BigInt.asUintN(64, S(v >> 32n, 32)) << 64n | BigInt.asUintN(64, S(v, 32)) : v & M(64));
/** The lanes that “l”, “r”, “la” and “ra” name, of n lanes. */
const part = (l: bigint[], p: string): bigint[] => (p === 'l' ? l.slice(l.length / 2) : p === 'r' ? l.slice(0, l.length / 2) : l.filter((_, i) => i % 2 === (p === 'la' ? 1 : 0)));
const position = (st: DspState): number => Number(st.ctrl & (st.wide ? 0x7fn : 0x3fn)), move = (st: DspState, p: number) => { const m = st.wide ? 0x7fn : 0x3fn; st.ctrl = st.ctrl & ~m | BigInt(p) & m; };
/** Bits of DSPControl chosen by the mask of rddsp and wrdsp. */
export const dspMask = (mask: number, wide: boolean): bigint => [wide ? 0x7fn : 0x3fn, 0x1f80n, 0x2000n, 0xff0000n, wide ? 0xff000000n : 0x0f000000n, 0x4000n].reduce((r, x, i) => (mask >> i & 1 ? r | x : r), 0n);
const test: Record<string, (a: bigint, b: bigint) => boolean> = { eq: (a, b) => a === b, lt: (a, b) => a < b, le: (a, b) => a <= b };

function make(name: string): DspRun | null {
  let m: RegExpMatchArray | null;
  // sums, differences (halved: without overflow), magnitudes
  if ((m = name.match(/^(add|sub)(q|u)(h)?(_s|_r)?_(qb|ob|ph|qh|w|pw|l)$/))) {
    const [, op, kind, half, opt] = m, [w, n] = FORM[m[5]], s = kind === 'q', r = range(w, s);
    return (a, st) => out(join(lanes(a[0], w, n, s).map((x, i) => {
      const y = lane(a[1], w, i, s), v = op === 'add' ? x + y : x - y; if (half) return (opt === '_r' ? v + 1n : v) >> 1n;
      if (inside(v, r)) return v; over(st, 20); return opt === '_s' ? clamp(v, r) : v;
    }), w), w * n, st);
  }
  if ((m = name.match(/^absq_s_(qb|ob|ph|qh|w|pw|l)$/))) { const [w, n] = FORM[m[1]], r = range(w, true); return (a, st) => out(join(lanes(a[0], w, n, true).map((x) => { const v = x < 0n ? -x : x; if (v > r[1]) { over(st, 20); return r[1]; } return v; }), w), w * n, st); }
  if (name === 'addsc') return (a, st) => { const v = (a[0] & M(32)) + (a[1] & M(32)); st.ctrl = st.ctrl & ~0x2000n | (v >> 32n) << 13n; return word(v, st); };
  if (name === 'addwc') return (a, st) => { const v = S(a[0], 32) + S(a[1], 32) + (st.ctrl >> 13n & 1n); if (!inside(v, range(32, true))) over(st, 20); return word(v, st); };
  if (name === 'modsub') return (a, st) => { const x = a[0] & M(32); return word(x ? x - (a[1] & 255n) : a[1] >> 8n & M(16), st); };
  if ((m = name.match(/^raddu_(w_qb|l_ob)$/))) { const n = m[1] === 'l_ob' ? 8 : 4; return (a) => lanes(a[0], 8, n).reduce((x, y) => x + y, 0n); }
  // comparisons: to the condition bits of DSPControl, to a register, to both; choice by these bits
  if ((m = name.match(/^cmp(u|gu|gdu)?_(eq|lt|le)_(qb|ob|ph|qh|pw)$/))) {
    const [w, n] = FORM[m[3]], s = !m[1], f = test[m[2]], bits = (x: bigint, y: bigint) => lanes(x, w, n, s).reduce((r, v, i) => (f(v, lane(y, w, i, s)) ? r | 1n << BigInt(i) : r), 0n), kept = ~(M(n) << 24n);
    if (m[1] === 'gu') return (a) => bits(a[0], a[1]);
    if (m[1] === 'gdu') return (a, st) => { const r = bits(a[0], a[1]); st.ctrl = st.ctrl & kept | r << 24n; return r; };
    return (a) => a[0] & kept | bits(a[1], a[2]) << 24n;
  }
  if ((m = name.match(/^pick_(qb|ob|ph|qh|pw)$/))) { const [w, n] = FORM[m[1]]; return (a, st) => out(join(lanes(a[1], w, n).map((x, i) => (a[0] >> BigInt(24 + i) & 1n ? x : lane(a[2], w, i))), w), w * n, st); }
  if ((m = name.match(/^packrl_(ph|pw)$/))) { const [w, n] = FORM[m[1]]; return (a, st) => out(join([lane(a[1], w, 1), lane(a[0], w, 0)], w), w * n, st); }
  // shifts of lanes
  if ((m = name.match(/^sh(ll|ra|rl)v?(_s|_r)?_(qb|ob|ph|qh|w|pw)$/))) {
    const [, op, opt] = m, [w, n] = FORM[m[3]], s = op === 'ra' || op === 'll' && w > 8, r = range(w, s);
    return (a, st) => { const c = a[1] & BigInt(w - 1); return out(join(lanes(a[0], w, n, s).map((x) => { if (op !== 'll') return opt === '_r' && c ? (x >> c - 1n) + 1n >> 1n : x >> c; const v = x << c; if (inside(v, r)) return v; over(st, 22); return opt === '_s' ? clamp(v, r) : v; }), w), w * n, st); };
  }
  // changes of precision
  if ((m = name.match(/^prece(q|qu|u)_(?:w|pw|l|s_l|ph|qh)_(ph|qh|pw|qb|ob)(la|ra|l|r)$/))) { const [w, n] = FORM[m[2]], up = m[1] === 'q' ? BigInt(w) : m[1] === 'qu' ? 7n : 0n, p = m[3]; return (a, st) => out(join(part(lanes(a[0], w, n), p).map((x) => x << up), 2 * w), w * n, st); }
  if ((m = name.match(/^precrq_(qb_ph|ph_w|ob_qh|qh_pw|pw_l)$/)) || (m = name.match(/^precr_(qb_ph|ob_qh)$/))) { const [w, n] = FORM[m[1].split('_')[0]], k = name[5] === 'q' ? w : 0; return (a, st) => out(join([...lanes(a[1], 2 * w, n / 2), ...lanes(a[0], 2 * w, n / 2)].map((x) => x >> BigInt(k)), w), w * n, st); }
  if ((m = name.match(/^precrq_rs_(ph_w|qh_pw)$/))) { const n = m[1] === 'ph_w' ? 1 : 2; return (a, st) => out(join([...lanes(a[1], 32, n, true), ...lanes(a[0], 32, n, true)].map((x) => { const v = x + 0x8000n; if (v > M(31)) { over(st, 22); return 0x7fffn; } return v >> 16n; }), 16), 32 * n, st); }
  if ((m = name.match(/^precrqu_s_(qb_ph|ob_qh)$/))) { const n = m[1] === 'qb_ph' ? 2 : 4; return (a, st) => out(join([...lanes(a[1], 16, n, true), ...lanes(a[0], 16, n, true)].map((x) => { if (x < 0n) { over(st, 22); return 0n; } if (x > 0x7f80n) { over(st, 22); return 255n; } return x >> 7n; }), 8), 16 * n, st); }
  // (rt, rs, count): the lanes of rt above those of rs
  if (/^precr_sra(_r)?_ph_w$/.test(name)) { const r = name.includes('_r_'); return (a, st) => { const c = a[2] & 31n, f = (v: bigint) => (r && c ? (S(v, 32) >> c - 1n) + 1n >> 1n : S(v, 32) >> c); return word(join([f(a[1]), f(a[0])], 16), st); }; }
  if (/^precr_sra(_r)?_qh_pw$/.test(name)) { const r = name.includes('_r_'); return (a) => { const c = a[2] & 31n; return join([...lanes(a[1], 32, 2, true), ...lanes(a[0], 32, 2, true)].map((x) => (r && c ? (x >> c - 1n) + 1n >> 1n : x >> c)), 16); }; }
  // products
  if ((m = name.match(/^mul(_s)?_ph$/))) { const s = !!m[1], r = range(16, true); return (a, st) => word(join(lanes(a[0], 16, 2, true).map((x, i) => { const v = x * lane(a[1], 16, i, true); if (inside(v, r)) return v; over(st, 21); return s ? clamp(v, r) : v; }), 16), st); }
  if ((m = name.match(/^mulq_(s|rs)_(ph|qh|w)$/))) {
    const [w, n] = FORM[m[2]], half = m[1] === 'rs' ? 1n << BigInt(w - 1) : 0n, min = -(1n << BigInt(w - 1));
    return (a, st) => out(join(lanes(a[0], w, n, true).map((x, i) => { const y = lane(a[1], w, i, true); if (x === min && y === min) { over(st, 21); return M(w - 1); } return 2n * x * y + half >> BigInt(w); }), w), w * n, st);
  }
  if ((m = name.match(/^muleq_s_(?:w_ph|pw_qh)(l|r)$/))) { const n = name.includes('_pw_') ? 4 : 2, p = m[1]; return (a, st) => { const y = part(lanes(a[1], 16, n, true), p); return out(join(part(lanes(a[0], 16, n, true), p).map((x, i) => fraction(x, y[i], 16, st, 21)), 32), 16 * n, st); }; }
  if ((m = name.match(/^muleu_s_(?:ph_qb|qh_ob)(l|r)$/))) { const n = name.includes('_qh_') ? 8 : 4, p = m[1]; return (a, st) => out(join(part(lanes(a[0], 8, n), p).map((x, i) => { const v = x * lane(a[1], 16, i); if (v > M(16)) { over(st, 21); return M(16); } return v; }), 16), 8 * n, st); }
  // products added to an accumulator (ac, rs, rt)
  const sum = (big: boolean, f: (a: bigint[], st: DspState) => bigint): DspRun => (big ? (a, st) => BigInt.asUintN(128, a[0] + f(a, st)) : (a, st) => back(acc(a[0], st) + f(a, st), st));
  if ((m = name.match(/^dp(a|s)u_h_(qb|ob)(l|r)$/))) { const n = FORM[m[2]][1], g = m[1] === 'a' ? 1n : -1n, p = m[3]; return sum(n === 8, (a) => { const y = part(lanes(a[2], 8, n), p); return g * part(lanes(a[1], 8, n), p).reduce((r, x, i) => r + x * y[i], 0n); }); }
  if ((m = name.match(/^dp(a|s)(q)?(x)?(_s|_sa)?_w_(ph|qh)$/))) {
    const [, op, q, x, opt] = m, n = FORM[m[5]][1], g = op === 'a' ? 1n : -1n;
    const f = (a: bigint[], st: DspState) => { const y = lanes(a[2], 16, n, true); if (x) y.reverse(); return g * lanes(a[1], 16, n, true).reduce((r, v, i) => r + (q ? fraction(v, y[i], 16, st, 16 + st.ac) : v * y[i]), 0n); };
    if (opt !== '_sa') return sum(n === 4, f);
    return (a, st) => { const v = S(acc(a[0], st) + f(a, st), 64), r = range(32, true); if (!inside(v, r)) over(st, 16 + st.ac); return back(clamp(v, r), st); };
  }
  if ((m = name.match(/^dp(a|s)q_sa_l_w$/))) { const g = m[1] === 'a' ? 1n : -1n, r = range(64, true); return (a, st) => { const v = acc(a[0], st) + g * fraction(S(a[1], 32), S(a[2], 32), 32, st, 16 + st.ac); if (!inside(v, r)) over(st, 16 + st.ac); return back(clamp(v, r), st); }; }
  if ((m = name.match(/^dp(a|s)q_sa_l_pw$/))) {
    const g = m[1] === 'a' ? 1n : -1n; return (a, st) => { const y = lanes(a[2], 32, 2, true), v = a[0] + g * lanes(a[1], 32, 2, true).reduce((r, x, i) => r + fraction(x, y[i], 32, st, 16 + st.ac), 0n); const b = v >> 64n & 1n; if (b === (v >> 63n & 1n)) return BigInt.asUintN(128, v); over(st, 16 + st.ac); return BigInt.asUintN(128, b ? -(1n << 63n) : M(63)); };
  }
  if (name === 'mulsa_w_ph') return sum(false, (a) => lane(a[1], 16, 1, true) * lane(a[2], 16, 1, true) - lane(a[1], 16, 0, true) * lane(a[2], 16, 0, true));
  if ((m = name.match(/^mulsaq_s_(w_ph|w_qh|l_pw)$/))) { const [w, n] = FORM[m[1].slice(2)]; return sum(n * w === 64, (a, st) => { const y = lanes(a[2], w, n, true); return lanes(a[1], w, n, true).reduce((r, x, i) => { const v = fraction(x, y[i], w, st, 16 + st.ac); return i % 2 ? r + v : r - v; }, 0n); }); }
  if ((m = name.match(/^maq_s(a)?_w_(phl|phr|qhll|qhlr|qhrl|qhrr)$/))) {
    const k = { phl: 1, phr: 0, qhll: 3, qhlr: 2, qhrl: 1, qhrr: 0 }[m[2]]!, big = m[2][0] === 'q', f = (a: bigint[], st: DspState) => fraction(lane(a[1], 16, k, true), lane(a[2], 16, k, true), 16, st, 16 + st.ac);
    if (!m[1]) return sum(big, f);
    // saturated on 32 bits: bit 32 of the sum tells its sign
    return (a, st) => { const v = (big ? a[0] : acc(a[0], st)) + f(a, st), b = v >> 32n & 1n; let r = S(v, 32); if (b !== (v >> 31n & 1n)) { over(st, 16 + st.ac); r = b ? -(1n << 31n) : M(31); } return big ? BigInt.asUintN(128, r) : back(r, st); };
  }
  if ((m = name.match(/^maq_s_l_pw(l|r)$/))) { const k = m[1] === 'l' ? 1 : 0; return sum(true, (a, st) => fraction(lane(a[1], 32, k, true), lane(a[2], 32, k, true), 32, st, 16 + st.ac)); }
  if ((m = name.match(/^dm(add|sub)(u)?$/))) { const g = m[1] === 'add' ? 1n : -1n, s = !m[2]; return sum(true, (a) => { const y = lanes(a[2], 32, 2, s); return g * lanes(a[1], 32, 2, s).reduce((r, x, i) => r + x * y[i], 0n); }); }
  // numbers taken out of an accumulator: (ac, count)
  if ((m = name.match(/^(d)?extrv?(_r|_rs)?_(w|l)$/))) {
    const [, d, opt, f] = m, big = !!d, size = f === 'l' ? 64 : 32;
    return (a, st) => {
      // one more bit below: the half that rounds
      const c = a[1] & (big ? 63n : 31n), t = (big ? S(a[0], 128) : acc(a[0], st)) * 2n >> c, r = t + 1n, limit = range(big ? 65 : 33, true); if (!big && !inside(t, limit)) over(st, 23);
      const bad = !inside(r, limit); if (bad && (opt || !big)) over(st, 23);
      const v = !opt ? t >> 1n : opt === '_rs' && bad ? (r < 0n ? -(1n << BigInt(size - 1)) : M(size - 1)) : r >> 1n; return size === 64 ? v & M(64) : word(v, st);
    };
  }
  if ((m = name.match(/^(d)?extrv?_s_h$/))) { const big = !!m[1], r = range(16, true); return (a, st) => { const v = (big ? S(a[0], 128) : acc(a[0], st)) >> (a[1] & 31n); if (!inside(v, r)) over(st, 23); return word(clamp(v, r), st); }; }
  // a field that ends at the position of DSPControl: (ac, size − 1)
  if ((m = name.match(/^(d)?extp(dp)?v?$/))) {
    const big = !!m[1], down = !!m[2];
    return (a, st) => {
      const size = Number(a[1] & (big ? 63n : 31n)), at = position(st) - size; if (at < 0) { st.ctrl |= 0x4000n; return 0n; } st.ctrl &= ~0x4000n; if (down) move(st, at - 1);
      const v = (big ? a[0] : BigInt.asUintN(64, acc(a[0], st))) >> BigInt(at) & M(size + 1); return big ? v & M(64) : v;
    };
  }
  if (/^d?shilov?$/.test(name)) { const big = name[0] === 'd'; return (a, st) => { const c = Number(S(a[1], big ? 7 : 6)), v = big ? a[0] : BigInt.asUintN(64, acc(a[0], st)), r = c >= 0 ? v >> BigInt(c) : v << BigInt(-c); return big ? r & M(128) : back(r, st); }; }
  if (/^d?mthlip$/.test(name)) { const big = name[0] === 'd', n = big ? 64 : 32; return (a, st) => { const p = position(st); if (p <= n) move(st, p + n); return big ? (a[0] & M(64)) << 64n | a[1] & M(64) : back((acc(a[0], st) & M(32)) << 32n | a[1] & M(32), st); }; }
  if (name === 'rddsp') return (a, st) => a[0] & dspMask(Number(a[1]), st.wide);
  if (name === 'wrdsp') return (a, st) => { const k = dspMask(Number(a[2]), st.wide); return a[0] & ~k | a[1] & k; };
  // fields and bits
  if (/^d?insv$/.test(name)) { const big = name[0] === 'd'; return (a, st) => { const p = Number(st.ctrl & (big ? 0x7fn : 0x1fn)), n = Number(st.ctrl >> 7n & 63n), w = st.wide ? 64 : 32; if (!n || p + n - 1 > w) return a[0]; const k = M(n) << BigInt(p), r = a[0] & ~k | a[1] << BigInt(p) & k; return big ? r & M(64) : word(r, st); }; }
  if (name === 'bitrev') return (a) => { let r = 0n; for (let i = 0n; i < 16n; i++) if (a[0] >> i & 1n) r |= 1n << 15n - i; return r; };
  if (name === 'append') return (a, st) => { const c = a[2] & 31n; return word(a[0] << c | a[1] & M(Number(c)), st); };
  if (name === 'prepend') return (a, st) => { const c = a[2] & 31n; return word(c ? (a[0] & M(32)) >> c | (a[1] & M(Number(c))) << 32n - c : a[0], st); };
  if (name === 'balign') return (a, st) => { const c = a[2] & 3n; return word(c === 1n || c === 3n ? a[0] << 8n * c | (a[1] & M(32)) >> 8n * (4n - c) : a[0], st); };
  if (name === 'dappend') return (a) => { const c = a[2] & 31n; return (a[0] << c | a[1] & M(Number(c))) & M(64); };
  if (/^prepend[wd]$/.test(name)) { const more = name.endsWith('d') ? 32n : 0n; return (a) => { const c = (a[2] & 31n) + more; return c ? a[0] >> c | (a[1] & M(Number(c))) << 64n - c & M(64) : a[0]; }; }
  if (name === 'dbalign') return (a) => { const c = a[2] & 7n; return c === 0n || c === 2n || c === 4n ? a[0] : (a[0] << 8n * c | a[1] >> 8n * (8n - c)) & M(64); };
  if ((m = name.match(/^replv?_(qb|ob|ph|qh|pw)$/))) { const [w, n] = FORM[m[1]]; return (a, st) => out(join(Array<bigint>(n).fill(a[0]), w), w * n, st); }
  return null;
}

const known = new Map<string, DspRun | null>();
/** What the instruction of this name (its dots written as underscores) computes; null for a name that is not of the module. */
export function mipsDsp(name: string): DspRun | null { let f = known.get(name); if (f === undefined) known.set(name, f = make(name)); return f; }
