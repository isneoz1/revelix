// V8 code cache: JavaScript compiled to bytecode by Node.js, Electron or Chrome (bytenode .jsc, pkg, Cocos, code cache).
// The header holds a hash of the V8 version: the version is found by computing the hash of every plausible one.
import { plural } from '../util/cut.ts';

/** V8 version → Node.js releases that ship it (nodejs.org/dist/index.json). */
const NODE = '14.6.202.34=26.1.0-26.15.0;14.6.202.33=26.0.0;14.1.146.11=25.0.0-25.9.0;13.6.233.17=24.12.0-24.24.0;13.6.233.10=24.1.0-24.11.1;13.6.233.8=24.0.0-24.0.2;12.9.202.28=23.1.0-23.11.1;12.9.202.26=23.0.0;12.4.254.21=22.4.0-22.24.0;12.4.254.20=22.3.0;12.4.254.14=22.0.0-22.2.0;11.8.172.17=21.2.0-21.7.3;11.8.172.15=21.1.0;11.8.172.13=21.0.0;11.3.244.8=20.1.0-20.20.2;11.3.244.4=20.0.0;10.8.168.25=19.4.0-19.9.0;10.8.168.21=19.3.0;10.8.168.20=19.2.0;10.7.193.20=19.1.0;10.7.193.13=19.0.0-19.0.1;10.2.154.26=18.14.2-18.20.8;10.2.154.23=18.13.0-18.14.1;10.2.154.15=18.9.0-18.12.1;10.2.154.13=18.6.0-18.8.0;10.2.154.4=18.3.0-18.5.0;10.1.124.8=18.0.0-18.2.0;9.6.180.15=17.3.0-17.9.1;9.6.180.14=17.2.0;9.5.172.25=17.1.0;9.5.172.21=17.0.0-17.0.1;9.4.146.26=16.17.0-16.20.2;9.4.146.24=16.13.1-16.16.0;9.4.146.19=16.11.0-16.13.0;9.3.345.19=16.10.0;9.3.345.16=16.9.0-16.9.1;9.2.230.21=16.6.0-16.8.0;9.1.269.38=16.5.0;9.1.269.36=16.4.0-16.4.2;9.0.257.25=16.2.0-16.3.0;9.0.257.24=16.1.0;9.0.257.17=16.0.0;8.6.395.17=15.0.1-15.14.0;8.6.395.16=15.0.0;8.4.371.23=14.17.0-14.21.3;8.4.371.19=14.6.0-14.16.1;8.3.110.9=14.5.0;8.1.307.31=14.1.0-14.4.0;8.1.307.30=14.0.0;7.9.317.25=13.3.0-13.14.0;7.9.317.23=13.2.0;7.8.279.17=13.0.0-13.1.0;7.8.279.23=12.16.0-12.22.12;7.7.299.13=12.12.0-12.15.0;7.7.299.11=12.11.0-12.11.1;7.6.303.29=12.9.0-12.10.0;7.5.288.22=12.5.0-12.8.1;7.4.288.27=12.3.0-12.4.0;7.4.288.21=12.0.0-12.2.0;7.0.276.38=11.2.0-11.15.0;7.0.276.32=11.1.0;7.0.276.28=11.0.0;6.8.275.32=10.11.0-10.24.1;6.8.275.30=10.10.0;6.8.275.24=10.9.0;6.7.288.49=10.7.0-10.8.0;6.7.288.46=10.5.0-10.6.0;6.7.288.45=10.4.1;6.7.288.43=10.4.0;6.6.346.32=10.2.0-10.3.0;6.6.346.27=10.1.0;6.6.346.24=10.0.0;6.2.414.46=9.3.0-9.11.2;6.2.414.44=9.2.0-9.2.1;6.2.414.32=9.0.0-9.1.0;6.2.414.78=8.16.2-8.17.0;6.2.414.77=8.16.0-8.16.1;6.2.414.75=8.14.1-8.15.1;6.2.414.72=8.13.0-8.14.0;6.2.414.66=8.12.0;6.2.414.54=8.11.2-8.11.4;6.2.414.50=8.10.0-8.11.1;6.1.534.50=8.9.4;6.1.534.48=8.9.2-8.9.3;6.1.534.47=8.9.1;6.1.534.46=8.9.0;6.1.534.42=8.7.0-8.8.1;6.0.287.53=8.5.0-8.6.0;6.0.286.52=8.3.0-8.4.0;5.8.283.41=8.0.0-8.2.1;5.5.372.43=7.8.0-7.10.1;5.5.372.42=7.7.4;5.5.372.41=7.7.0-7.7.3;5.5.372.40=7.6.0;5.4.500.48=7.5.0;5.4.500.45=7.3.0-7.4.0;5.4.500.44=7.2.1;5.4.500.43=7.2.0;5.4.500.36=7.0.0-7.1.0;5.1.281.111=6.12.3-6.17.1;5.1.281.109=6.12.1-6.12.2;5.1.281.108=6.11.4-6.12.0;5.1.281.107=6.11.3;5.1.281.103=6.11.1-6.11.2;5.1.281.102=6.11.0;5.1.281.101=6.10.3;5.1.281.98=6.10.2;5.1.281.95=6.10.1;5.1.281.93=6.10.0;5.1.281.89=6.9.3-6.9.5;5.1.281.88=6.9.2;5.1.281.84=6.8.0-6.9.1;5.1.281.83=6.6.0-6.7.0;5.1.281.81=6.5.0;5.0.71.60=6.4.0;5.0.71.57=6.3.1;5.0.71.52=6.2.1-6.3.0;5.0.71.47=6.2.0;5.0.71.35=6.0.0-6.1.0';
const M64 = (1n << 64n) - 1n, MUL = 0xc6a4a7935bd1e995n, MLO = Number(MUL & 0xffffffffn) | 0;
/** Hash of an integer (Thomas Wang), then 64-bit combination, as in V8's base/functional.h. */
const hash = (v: number): bigint => { v = (~v + (v << 15)) >>> 0; v = (v ^ (v >>> 12)) >>> 0; v = (v + (v << 2)) >>> 0; v = (v ^ (v >>> 4)) >>> 0; v = Math.imul(v, 2057) >>> 0; return BigInt((v ^ (v >>> 16)) >>> 0); };
const scramble = (v: bigint): bigint => { v = (v * MUL) & M64; v ^= v >> 47n; return (v * MUL) & M64; };
const combine = (seed: bigint, v: bigint): bigint => ((seed ^ v) * MUL) & M64;
/** Versions whose hash is this one. Until V8 9.x the parts were combined from the last to the first. */
export function v8Versions(want: number): string[] {
  const S = Array.from({ length: 1400 }, (_, i) => scramble(hash(i))), lo = S.map((v) => Number(v & 0xffffffffn) | 0), out: string[] = [], w = want | 0;
  for (let a = 4; a <= 20; a++) for (let b = 0; b <= 9; b++) { const ab = combine(combine(0n, S[a]), S[b]); for (let c = 0; c < 1400; c++) { const s = Number(combine(ab, S[c]) & 0xffffffffn) | 0; for (let d = 0; d < 256; d++) if (Math.imul(s ^ lo[d], MLO) === w) out.push(`${a}.${b}.${c}.${d}`); } }
  if (out.length) return out;
  for (let d = 0; d < 256; d++) { const sd = combine(0n, S[d]); for (let c = 0; c < 1000; c++) { const dc = combine(sd, S[c]); for (let b = 0; b <= 9; b++) { const s = Number(combine(dc, S[b]) & 0xffffffffn) | 0; for (let a = 4; a <= 12; a++) if (Math.imul(s ^ lo[a], MLO) === w) out.push(`${a}.${b}.${c}.${d}`); } } }
  return out;
}
const isMagic = (b: Buffer): boolean => b.length >= 24 && b.readUInt16LE(2) === 0xc0de;
/** Position of the payload length: the field that, with its header, gives the size of the file. The layout changed several times. */
function layout(b: Buffer): { at: number; header: number } | null {
  for (const at of [20, 16, 24, 28, 12]) { if (at + 8 > b.length) continue; const n = b.readUInt32LE(at); for (const h of [32, 24, 28, 40, 20, 36]) if (h >= at + 4 && n + h === b.length) return { at, header: h }; }
  for (const at of [20, 16, 24, 28]) { if (at + 8 > b.length) continue; const n = b.readUInt32LE(at); if (n > 64 && n < b.length && b.length - n < 4096) return { at, header: at >= 20 ? 32 : 24 }; } // followed by other data
  return null;
}
export const isV8Cache = (b: Buffer): boolean => isMagic(b) && b.readUInt16LE(0) < 0x4000 && layout(b) !== null;
export interface V8Cache { info: Record<string, unknown>; strings: { offset: string; text: string }[]; notes: string[] }
export function v8Cache(b: Buffer): V8Cache {
  if (!isMagic(b)) throw new Error('V8 code cache expected (0xC0DExxxx at the beginning)');
  const u = (o: number) => b.readUInt32LE(o), hx = (v: number) => '0x' + v.toString(16).padStart(8, '0'), l = layout(b), vh = u(4), src = u(8), versions = v8Versions(vh), notes: string[] = [], nodes = new Map(NODE.split(';').map((x) => x.split('=') as [string, string]));
  const known = versions.filter((v) => nodes.has(v)), best = known.length ? known : versions, chrome = (v: string) => { const [a, c] = v.split('.').map(Number); return a * 10 + c; };
  const strings: { offset: string; text: string }[] = [], start = l?.header ?? 24; for (const m of b.toString('latin1', start).matchAll(/[\x20-\x7e\t\n\r]{3,}/g)) if (/[A-Za-z]{2}/.test(m[0])) strings.push({ offset: '0x' + (start + m.index).toString(16), text: m[0] });
  for (const m of b.toString('latin1', start).matchAll(/(?:[\x20-\x7e]\0){4,}/g)) strings.push({ offset: '0x' + (start + m.index).toString(16), text: m[0].replace(/\0/g, '') });
  if (!versions.length) notes.push('the V8 version could not be found from its hash (modified build, or a version before 5)'); else if (best.length > 1) notes.push(`${plural(best.length, 'version')} give this hash: ${best.slice(0, 5).join(', ')}`);
  if (!l) notes.push('the length of the bytecode does not match the size of the file: truncated, encrypted or an unknown layout');
  notes.push('The bytecode itself depends on the exact V8 version: it is not turned back into JavaScript here.');
  return { info: { format: 'V8 code cache', v8_version: best[0] ?? 'unknown', ...(nodes.has(best[0]) ? { node_js: nodes.get(best[0]) } : best[0] ? { chrome_or_electron: `Chrome ${chrome(best[0])}` } : {}), magic: hx(u(0)), version_hash: hx(vh), source_length: src & 0x7fffffff, kind: src >>> 31 ? 'module' : 'script', flags_hash: hx(u(12)), ...(l && l.at === 20 ? { read_only_snapshot_checksum: hx(u(16)) } : {}), ...(l ? { header: l.header, bytecode: u(l.at), checksum: u(l.at + 4) ? hx(u(l.at + 4)) : 'not written' } : {}), file_size: b.length, strings: strings.length }, strings, notes };
}
