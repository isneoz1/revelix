// Components that a file states by itself: lock files of every package manager, records left by an installation (gems,
// Composer, conda, R, Erlang releases, WordPress…), libraries named in web pages, scripts and style sheets.
import type { Component } from './sbom.ts';
import { manifestInfo } from '../formats/manifests.ts';
import { isLockfile, lockedComponents, npmName } from '../formats/lockfiles.ts';
import { libraries } from '../web/tech.ts';
import { readText } from '../util/files.ts';

const enc = (s: string): string => encodeURIComponent(s).replace(/%2F/g, '/');
const g1 = (s: string, re: RegExp): string | undefined => re.exec(s)?.[1]?.trim();
/** What an installed package says of itself, by the path where its package manager puts it. */
const INSTALLED: [RegExp, (s: string, path: string) => Partial<Component>[] | null][] = [
  [/(?:^|\/)specifications\/(?:default\/)?[^/]+\.gemspec$/, (s) => { const name = g1(s, /\bname\s*=\s*["']([^"']+)/), version = g1(s, /\bversion\s*=\s*(?:Gem::Version\.new\()?["']([^"']+)/), lic = g1(s, /\blicenses?\s*=\s*\[?["']([^"']+)/); return name && version ? [{ name, version, purl: `pkg:gem/${name}@${version}`, ...(lic ? { licenses: [lic] } : {}), source: 'Ruby gem (gemspec)' }] : null; }],
  [/(?:^|\/)vendor\/composer\/installed\.json$/, (s) => { const j = JSON.parse(s); return (j.packages ?? (Array.isArray(j) ? j : [])).filter((p: any) => p.name && p.version).map((p: any) => ({ name: p.name, version: String(p.version).replace(/^v(?=\d)/, ''), purl: `pkg:composer/${p.name}@${String(p.version).replace(/^v(?=\d)/, '')}`, licenses: p.license?.length ? p.license : undefined, source: 'Composer (installed.json)' })); }],
  [/(?:^|\/)conda-meta\/[^/]+\.json$/, (s) => { const j = JSON.parse(s); return j.name && j.version ? [{ name: j.name, version: j.version, purl: `pkg:conda/${j.name}@${j.version}`, licenses: j.license ? [j.license] : undefined, source: 'conda (installed)' }] : null; }],
  [/(?:^|\/)[^/]+\/DESCRIPTION$/, (s) => { const name = g1(s, /^Package:[ \t]*(\S+)/m), version = g1(s, /^Version:[ \t]*(\S+)/m), lic = g1(s, /^License:[ \t]*(.+)/m); return name && version && /^Built:/m.test(s) ? [{ name, version, purl: `pkg:cran/${name}@${version}`, ...(lic ? { licenses: [lic] } : {}), source: 'R package (installed)' }] : null; }],
  [/(?:^|\/)ebin\/[^/]+\.app$/, (s) => { const name = g1(s, /\{\s*application\s*,\s*'?(\w+)/), version = g1(s, /\{\s*vsn\s*,\s*"([^"]+)"/); return name && version ? [{ name, version, source: 'Erlang application (.app)', ...(/Erlang\/OTP|ericsson/i.test(s) || /^(?:kernel|stdlib|crypto|ssl|sasl|compiler|inets|public_key|asn1|mnesia|runtime_tools|syntax_tools|tools|os_mon|xmerl|elixir|logger|iex|mix|eex|ex_unit)$/.test(name) ? {} : { purl: `pkg:hex/${name}@${version}` }) }] : null; }],
  [/(?:^|\/)wp-includes\/version\.php$/, (s) => { const version = g1(s, /\$wp_version\s*=\s*'([^']+)'/); return version ? [{ type: 'application', name: 'WordPress', version, source: 'WordPress (version.php)' }] : null; }],
  [/(?:^|\/)wp-content\/plugins\/[^/]+\/[^/]+\.php$/, (s) => { const head = s.slice(0, 8192), name = g1(head, /^[ \t/*#@]*Plugin Name:[ \t]*(.+)$/m), version = g1(head, /^[ \t/*#@]*Version:[ \t]*(\S+)/m); return name && version ? [{ name, version, source: 'WordPress plugin' }] : null; }],
  [/(?:^|\/)wp-content\/themes\/[^/]+\/style\.css$/, (s) => { const head = s.slice(0, 8192), name = g1(head, /^[ \t/*#@]*Theme Name:[ \t]*(.+)$/m), version = g1(head, /^[ \t/*#@]*Version:[ \t]*(\S+)/m); return name && version ? [{ name, version, source: 'WordPress theme' }] : null; }],
  [/(?:^|\/)oh_modules\/(?:.*\/)?oh-package\.json5?$/, (s) => { const j = manifestInfo('oh-package.json5', s); return j?.name && j.version ? [{ name: j.name, version: j.version, source: 'HarmonyOS library (installed)' }] : null; }],
  [/(?:^|\/)node_version\.h$/, (s) => { const v = ['MAJOR', 'MINOR', 'PATCH'].map((k) => g1(s, new RegExp(`#define NODE_${k}_VERSION (\\d+)`))); return v.every(Boolean) ? [{ type: 'framework', name: 'node', version: v.join('.'), purl: `pkg:generic/node@${v.join('.')}`, source: 'Node.js (headers)' }] : null; }],
];
export const statesComponents = (path: string): boolean => INSTALLED.some(([re]) => re.test(path)) || isLockfile(path.slice(path.lastIndexOf('/') + 1));
export function statedComponents(path: string, data: Buffer, where: string): Component[] {
  const file = path.slice(path.lastIndexOf('/') + 1), s = readText(data), done = (l: Partial<Component>[]): Component[] => l.map((c) => ({ type: 'library', where, ...c } as Component));
  for (const [re, read] of INSTALLED) if (re.test(path)) { const l = read(s, path); if (l?.length) return done(l); }
  if (!isLockfile(file)) return [];
  const info = manifestInfo(file, s); if (!info) return [];
  return done(lockedComponents(file, info).map((c) => ({ name: c.name, ...(c.group ? { group: c.group } : {}), version: c.version, ...(c.purl ? { purl: c.purl } : {}), source: `${info.format}${c.scope ? `, ${c.scope}` : ''}` })));
}
/** The package itself, from its own manifest (a library shipped as an archive). */
export function ownIdentity(path: string, data: Buffer): Partial<Component> | null {
  if (!/(?:^|\/)oh-package\.json5?$/.test(path)) return null;
  const j = manifestInfo('oh-package.json5', readText(data)); return j?.name ? { name: j.name, version: j.version, ...(j.license ? { licenses: [j.license] } : {}), source: j.format } : null;
}
/** Libraries that a page, a script or a style sheet names with their version. */
export function webComponents(path: string, data: Buffer, where: string): Component[] {
  const text = readText(data), css = /\.css$/i.test(path), page = /\.(?:x?html?|php|aspx?|jsp)$/i.test(path), urls = page ? [...text.matchAll(/\b(?:src|href)\s*=\s*["']?((?:https?:)?\/\/[^\s"'<>]+)/gi)].map((m) => (m[1].startsWith('//') ? `https:${m[1]}` : m[1])) : [];
  return libraries({ urls, scripts: css ? [] : [{ url: path, text }], styles: css ? [{ url: path, text }] : [] }).filter((l) => l.version).map((l) => { const npm = npmName(l.name) ?? (l.how !== 'licence banner' && /jsDelivr|^CDN$/.test(l.how) ? l.name : undefined); return { type: 'library', name: npm ?? l.name, version: l.version, ...(npm ? { purl: `pkg:npm/${enc(npm)}@${l.version}` } : {}), source: `web library (${l.how})`, where } as Component; });
}
