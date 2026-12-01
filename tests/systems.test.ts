// Inventaire de systèmes entiers (2.4) : paquets installés (Debian, Alpine, RPM), images de conteneur (docker save, OCI),
// paquets .deb, dossiers ; un logiciel compté une fois (fichiers possédés par les paquets) ; failles par écosystème
// de distribution, avis réunis par CVE, priorisation CISA KEV et FIRST EPSS.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { data, text, put, home } from './helpers.ts';
import { openArchive } from '../src/archive/archive.ts';
import { archiveComponents, dedupe, osvLookup, exploitInfo, cyclonedx, dpkgCmp, apkCmp, rpmCmp, mergeVulns, faultsOf, KEV_URLS, EPSS_URL, type Component } from '../src/native/sbom.ts';

// ───── Fabrication des fixtures : tar (fichiers, liens symboliques), ar (.deb), en-tête RPM, base rpmdb.sqlite ─────
type TarEntry = { name: string; data?: string | Buffer; link?: string };
function tarx(entries: TarEntry[]): Buffer {
  const out: Buffer[] = [];
  for (const e of entries) {
    const body = e.link !== undefined ? Buffer.alloc(0) : Buffer.from(e.data ?? ''), h = Buffer.alloc(512);
    h.write(e.name, 0); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116); h.write(body.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write('        ', 148);
    h.write(e.link !== undefined ? '2' : '0', 156);
    if (e.link !== undefined) h.write(e.link, 157);
    h.write('ustar\0' + '00', 257);
    let s = 0; for (const x of h) s += x;
    h.write(s.toString(8).padStart(6, '0') + '\0 ', 148);
    out.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  return Buffer.concat([...out, Buffer.alloc(1024)]);
}
function ar(files: [string, Buffer][]): Buffer {
  const parts: Buffer[] = [Buffer.from('!<arch>\n')];
  for (const [n, d] of files) {
    const h = Buffer.alloc(60, 0x20);
    h.write(n, 0); h.write('0', 16); h.write('0', 28); h.write('0', 34); h.write('100644', 40); h.write(String(d.length), 48); h.write('`\n', 58);
    parts.push(h, d);
    if (d.length % 2) parts.push(Buffer.from('\n'));
  }
  return Buffer.concat(parts);
}
const be32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); return b; };
/** En-tête RPM : [étiquette, type (4 INT32, 6 STRING, 8 STRING_ARRAY), valeur]. */
function rpmHeader(tags: [number, number, string | string[] | number | number[]][]): Buffer {
  const index: Buffer[] = [], store: Buffer[] = [];
  let off = 0;
  for (const [tag, type, v] of tags) {
    const l = Array.isArray(v) ? v : [v], d = type === 4 ? Buffer.concat((l as number[]).map(be32)) : Buffer.from((l as string[]).map((s) => s + '\0').join(''));
    index.push(be32(tag), be32(type), be32(off), be32(l.length));
    store.push(d); off += d.length;
  }
  return Buffer.concat([be32(tags.length), be32(off), ...index, ...store]);
}
async function rpmdb(headers: Buffer[]): Promise<Buffer> {
  const { DatabaseSync } = await import('node:sqlite'), dir = join(home, 'rpmdb-' + Math.random().toString(36).slice(2));
  mkdirSync(dir, { recursive: true });
  const f = join(dir, 'rpmdb.sqlite'), db = new DatabaseSync(f);
  db.exec('CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)');
  for (const h of headers) db.prepare('INSERT INTO Packages (blob) VALUES (?)').run(h);
  db.close();
  return readFileSync(f);
}
const elfWith = (s: string) => Buffer.concat([Buffer.from('\x7fELF\x02\x01\x01\0', 'latin1'), Buffer.alloc(120), Buffer.from(`\0${s}\0`, 'latin1'), Buffer.alloc(64)]);
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

// Système Debian 12 : os-release en lien symbolique (comme dans les vraies images), paquets installés et leurs fichiers
const DPKG = `Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.11-1~deb12u2

Package: libfoo1
Status: install ok installed
Architecture: amd64
Source: foo (1.2-3)
Version: 1.2-3+b1

Package: python3-urllib3
Status: install ok installed
Architecture: all
Source: python-urllib3
Version: 1.26.12-1+deb12u4

Package: oldpkg
Status: deinstall ok config-files
Architecture: amd64
Version: 0.1-1
`;
const DEBIAN: TarEntry[] = [
  { name: 'etc/os-release', link: '../usr/lib/os-release' },
  { name: 'usr/lib/os-release', data: 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n' },
  { name: 'var/lib/dpkg/status', data: DPKG },
  { name: 'var/lib/dpkg/info/libssl3:amd64.list', data: '/.\n/usr\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n' },
  { name: 'var/lib/dpkg/info/python3-urllib3.list', data: '/usr/lib/python3/dist-packages/urllib3-1.26.12.egg-info/PKG-INFO\n' },
  // fichier du paquet libssl3 : sa chaîne de version désigne ce paquet même, à ne pas recompter
  { name: 'usr/lib/x86_64-linux-gnu/libssl.so.3', data: elfWith('OpenSSL 3.0.11 19 Sep 2023') },
  // installé à la main (aucun paquet ne le possède) : compté
  { name: 'usr/local/bin/tool', data: elfWith('OpenSSL 1.1.1k  25 Mar 2021') },
  { name: 'usr/lib/python3/dist-packages/urllib3-1.26.12.egg-info/PKG-INFO', data: 'Metadata-Version: 2.1\nName: urllib3\nVersion: 1.26.12\n' },
  { name: 'usr/local/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA', data: 'Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n' },
];

test('comparaison des versions : dpkg, apk, rpmvercmp (cas de référence)', () => {
  const lt = (f: (a: string, b: string) => number, a: string, b: string) => assert.ok(f(a, b) < 0 && f(b, a) > 0, `${a} < ${b}`);
  lt(dpkgCmp, '1.0~rc1', '1.0'); lt(dpkgCmp, '2.0', '1:0.9'); lt(dpkgCmp, '2.36-9+deb12u9', '2.36-9+deb12u10'); lt(dpkgCmp, '1.0', '1.0a'); lt(dpkgCmp, '3.0.11-1~deb12u2', '3.0.13-1~deb12u1');
  assert.equal(dpkgCmp('1.0', '1.0-0'), 0);
  lt(apkCmp, '1.2.3_rc1', '1.2.3'); lt(apkCmp, '1.2.3-r9', '1.2.3-r10'); lt(apkCmp, '1.2.3-r5', '1.2.3_p1'); lt(apkCmp, '1.2', '1.2.1'); lt(apkCmp, '1.2.3_alpha', '1.2.3_beta');
  for (const [a, b] of [['1.0', '2.0'], ['2.0', '2.0.1'], ['2.0.1', '2.0.1a'], ['5.5p1', '5.5p2'], ['5.5p1', '5.5p10'], ['10xyz', '10.1xyz'], ['xyz.4', '8'], ['1.0~rc1', '1.0'], ['1.0~rc1', '1.0~rc2'], ['1.0', '1.0^'], ['1.0', '1.0^git1'], ['1.0~rc1', '1.0~rc1^git1'], ['2.0-1', '1:1.0-1'], ['2.34-83.el9.7', '2.34-100.el9_4.2']]) lt(rpmCmp, a, b);
  assert.equal(rpmCmp('1.0', '1.0'), 0);
});

test('sbom : système Debian dans une archive (lien os-release suivi, paquets, fichiers possédés, rien en double)', async () => {
  const d = await data('sbom', { target: put('sys/debian.tar', tarx(DEBIAN)), limit: 50 });
  assert.equal(d.fichier.systeme, 'Debian GNU/Linux 12 (bookworm)');
  const by = new Map<string, any>(d.liste.map((r: any) => [r.composant, r]));
  assert.equal(by.get('libssl3').purl, 'pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12');
  assert.ok(!by.has('oldpkg'), 'paquet désinstallé écarté');
  // la chaîne « OpenSSL 3.0.11 » vient du fichier du paquet libssl3 : pas un second composant
  assert.ok(!d.liste.some((r: any) => r.composant === 'openssl' && r.version === '3.0.11'), JSON.stringify(d.liste));
  assert.ok(d.liste.some((r: any) => r.composant === 'openssl' && r.version === '1.1.1k'), 'binaire installé à la main : compté');
  assert.match(by.get('urllib3').origine, /installé par le paquet python3-urllib3/);
  assert.equal(by.get('requests').origine, 'PyPI (métadonnées)');
});

test('OSV par distribution : paquet source et sa version, avis réunis par CVE, bonne version de Debian, pages suivantes', async () => {
  const z = openArchive(tarx(DEBIAN), 'tar', 'debian.tar')!, comps = dedupe(archiveComponents(z, 'debian.tar').comps);
  const asked: any[] = [];
  const res = (id: string, o: any) => new Response(JSON.stringify({ id, ...o }));
  const fake = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith('/querybatch')) {
      const qs = JSON.parse(String(init!.body)).queries;
      asked.push(...qs);
      if (qs.length === 1 && qs[0].page_token === 'p2') return new Response(JSON.stringify({ results: [{ vulns: [{ id: 'DEBIAN-CVE-2024-0003' }] }] }));
      return new Response(JSON.stringify({ results: qs.map((q: any) => (q.package.name === 'openssl' ? { vulns: [{ id: 'DSA-1' }, { id: 'DEBIAN-CVE-2024-0001' }, { id: 'DEBIAN-CVE-2024-0002' }], next_page_token: 'p2' } : q.package.purl?.startsWith('pkg:pypi/requests') ? { vulns: [{ id: 'GHSA-9wx4-h78v-vm56' }, { id: 'PYSEC-2024-1' }] } : {})) }));
    }
    const id = u.split('/').pop()!, deb = (fixed?: string, urgency?: string) => ({ package: { name: 'openssl', ecosystem: 'Debian:12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [])] }], ...(urgency ? { ecosystem_specific: { urgency } } : {}) });
    if (id === 'DSA-1') return res(id, { upstream: ['CVE-2024-0001', 'CVE-2024-0002'], summary: 'openssl - security update', affected: [{ package: { name: 'openssl', ecosystem: 'Debian:11' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.1.1w-0+deb11u2' }] }] }, deb('3.0.13-1~deb12u1'), { package: { name: 'openssl', ecosystem: 'Debian:13' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.3.0-1' }] }] }] });
    if (id === 'DEBIAN-CVE-2024-0001') return res(id, { upstream: ['CVE-2024-0001'], affected: [deb('3.0.13-1~deb12u1', 'low')] });
    if (id === 'DEBIAN-CVE-2024-0002') return res(id, { upstream: ['CVE-2024-0002'], affected: [deb('3.0.14-1~deb12u1')] });
    if (id === 'DEBIAN-CVE-2024-0003') return res(id, { upstream: ['CVE-2024-0003'], affected: [deb(undefined, 'unimportant')] });
    if (id === 'GHSA-9wx4-h78v-vm56') return res(id, { aliases: ['CVE-2024-35195'], severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N' }], affected: [{ package: { name: 'requests', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.32.0' }] }] }] });
    if (id === 'PYSEC-2024-1') return res(id, { aliases: ['CVE-2024-35195', 'GHSA-9wx4-h78v-vm56'], affected: [{ package: { name: 'requests', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.32.0' }] }] }] });
    return new Response('{}', { status: 404 });
  }) as typeof fetch;
  const r = await osvLookup(comps, undefined, fake);
  // Debian : par paquet source, à la version du source pour un binaire reconstruit (+b1) ; urllib3 couvert par son paquet
  assert.deepEqual(asked.find((q) => q.package.name === 'openssl'), { package: { name: 'openssl', ecosystem: 'Debian:12' }, version: '3.0.11-1~deb12u2' });
  assert.deepEqual(asked.find((q) => q.package.name === 'foo'), { package: { name: 'foo', ecosystem: 'Debian:12' }, version: '1.2-3' });
  assert.ok(!asked.some((q) => q.package.purl?.includes('urllib3')), 'composant installé par un paquet : pas de requête en double');
  const ssl = r.vulns.get(comps.find((c) => c.name === 'libssl3')!.purl!)!;
  // DSA-1 et les deux DEBIAN-CVE se recoupent : une entrée ; la version proposée est celle de Debian 12 et corrige les trois avis
  assert.equal(ssl.length, 2);
  const g = ssl.find((v) => v.aliases.includes('DSA-1'))!;
  assert.equal(g.id, 'DEBIAN-CVE-2024-0001');
  assert.deepEqual(g.fixed, ['3.0.14-1~deb12u1']);
  assert.equal(ssl.find((v) => v.id === 'DEBIAN-CVE-2024-0003')!.urgency, 'unimportant');
  assert.deepEqual([...faultsOf(ssl)].sort(), ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003']);
  // GHSA et PYSEC d'une même CVE : une seule faille
  const rq = r.vulns.get('pkg:pypi/requests@2.31.0')!;
  assert.equal(rq.length, 1);
  assert.equal(rq[0].id, 'GHSA-9wx4-h78v-vm56');
  assert.deepEqual(rq[0].fixed, ['2.32.0']);
  // Priorisation : KEV (premier lien en panne, miroir officiel en secours) et EPSS
  const urls: string[] = [];
  const prio = (async (url: string | URL | Request) => {
    const u = String(url);
    urls.push(u);
    if (u === KEV_URLS[0]) return new Response('indisponible', { status: 503 });
    if (u === KEV_URLS[1]) return new Response(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2024-0002', dateAdded: '2024-05-01', knownRansomwareCampaignUse: 'Known', dueDate: '2024-05-22' }] }));
    if (u.startsWith(EPSS_URL)) return new Response(JSON.stringify({ data: [{ cve: 'CVE-2024-0001', epss: '0.50000', percentile: '0.97' }, { cve: 'CVE-2024-0002', epss: '0.97000', percentile: '0.9999', date: '2024-06-01' }, { cve: 'CVE-2024-35195', epss: '0.00100', percentile: '0.20' }] }));
    return new Response('{}', { status: 404 });
  }) as typeof fetch;
  const e = await exploitInfo(r.vulns, undefined, prio);
  // CVE-2024-0003 n'a pas de score EPSS : dit, pas tu
  assert.deepEqual(e.notes, ['1 CVE sans score EPSS (trop récentes, réservées ou rejetées) : probabilité d’exploitation inconnue']);
  assert.ok(urls.some((u) => u.startsWith(EPSS_URL) && /cve=CVE-/.test(u)) && !urls.some((u) => /openssl|urllib3|requests/.test(u)), 'seuls des identifiants CVE sortent');
  assert.deepEqual(g.kev, { cve: 'CVE-2024-0002', added: '2024-05-01', ransomware: true, due: '2024-05-22' });
  assert.equal(g.epss!.cve, 'CVE-2024-0002');
  assert.equal(g.epss!.score, 0.97);
  // Export : priorité et priorité de la distribution en propriétés CycloneDX
  const bom = JSON.parse(cyclonedx({ type: 'container', name: 'debian.tar', source: 'fichier analysé', where: 'debian.tar' }, comps, [], r.vulns));
  const v = bom.vulnerabilities.find((x: any) => x.id === 'DEBIAN-CVE-2024-0001'), p = Object.fromEntries(v.properties.map((q: any) => [q.name, q.value]));
  assert.equal(p['cisa:kev'], 'true'); assert.equal(p['cisa:kev:knownRansomwareCampaignUse'], 'Known'); assert.equal(p['first:epss:score'], '0.97'); assert.equal(p['revelix:distroUrgency'], 'low');
  // Services en panne : notes, jamais d'erreur
  const down = (async () => new Response('', { status: 500 })) as typeof fetch;
  const e2 = await exploitInfo(r.vulns, undefined, down);
  assert.equal(e2.notes.length, 2);
});

test('mergeVulns : une faille par CVE, la version qui corrige chaque avis', () => {
  const m = mergeVulns([
    { id: 'GHSA-a', aliases: ['CVE-2025-1'], summary: 's', severity: '', fixed: ['1.2.0'] },
    { id: 'PYSEC-1', aliases: ['CVE-2025-1'], summary: '', severity: 'high', fixed: ['1.2.1'] },
    { id: 'GHSA-b', aliases: [], summary: 'autre', severity: '', fixed: [] },
  ]);
  assert.equal(m.length, 2);
  assert.deepEqual(m[0], { id: 'GHSA-a', aliases: ['CVE-2025-1', 'PYSEC-1'], summary: 's', severity: 'high', fixed: ['1.2.1'] });
});

test('sbom : Alpine (paquet d’origine, fichiers des paquets), Rocky Linux (base RPM SQLite, époque)', async () => {
  const apk = `C:Q1abc=\nP:busybox\nV:1.36.1-r29\nA:x86_64\nL:GPL-2.0-only\no:busybox\nF:bin\nR:busybox\n\nC:Q1def=\nP:busybox-binsh\nV:1.36.1-r29\nA:x86_64\no:busybox\n\n`;
  const alpine = await data('sbom', { target: put('sys/alpine.tar', tarx([{ name: 'etc/os-release', data: 'ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME="Alpine Linux v3.20"\n' }, { name: 'lib/apk/db/installed', data: apk }, { name: 'bin/busybox', data: elfWith('BusyBox v1.36.1 (2024-06-10) multi-call binary. OpenSSL 3.3.2 3 Sep 2024') }])) });
  assert.equal(alpine.fichier.systeme, 'Alpine Linux v3.20');
  assert.deepEqual(alpine.liste.map((r: any) => r.composant).sort(), ['alpine', 'busybox', 'busybox-binsh']);
  const z = openArchive(tarx([{ name: 'etc/os-release', data: 'ID=alpine\nVERSION_ID=3.20.3\n' }, { name: 'lib/apk/db/installed', data: apk }]), 'tar', 'a')!;
  assert.deepEqual(archiveComponents(z, 'a').comps.find((c) => c.name === 'busybox-binsh')!.osv, { name: 'busybox', ecosystem: 'Alpine:v3.20' });
  const h = rpmHeader([[1000, 6, 'openssl'], [1001, 6, '3.0.7'], [1002, 6, '24.el9'], [1003, 4, 1], [1022, 6, 'x86_64'], [1014, 6, 'Apache-2.0'], [1116, 4, [0, 1]], [1117, 8, ['openssl', 'libssl.so.3']], [1118, 8, ['/usr/bin/', '/usr/lib64/']]]);
  const rocky = tarx([{ name: 'etc/os-release', data: 'ID="rocky"\nVERSION_ID="9.3"\nPRETTY_NAME="Rocky Linux 9.3 (Blue Onyx)"\n' }, { name: 'var/lib/rpm/rpmdb.sqlite', data: await rpmdb([h]) }, { name: 'usr/lib64/libssl.so.3', data: elfWith('OpenSSL 3.0.7 1 Nov 2022') }]);
  const r = await data('sbom', { target: put('sys/rocky.tar', rocky) });
  assert.equal(r.fichier.systeme, 'Rocky Linux 9.3 (Blue Onyx)');
  const ssl = r.liste.find((q: any) => q.composant === 'openssl');
  assert.equal(ssl.version, '1:3.0.7-24.el9');
  assert.equal(ssl.purl, 'pkg:rpm/rocky/openssl@3.0.7-24.el9?arch=x86_64&epoch=1&distro=rocky-9.3');
  assert.equal(r.liste.filter((q: any) => q.composant === 'openssl').length, 1, 'la bibliothèque du paquet n’est pas recomptée');
  assert.deepEqual(archiveComponents(openArchive(rocky, 'tar', 'r')!, 'r').comps.find((c) => c.name === 'openssl')!.osv, { name: 'openssl', ecosystem: 'Rocky Linux:9' });
});

test('sbom : images de conteneur (docker save et OCI), couches superposées et fichiers retirés', async () => {
  const l1 = gzipSync(tarx([{ name: 'etc/os-release', data: 'ID=alpine\nVERSION_ID=3.19.1\nPRETTY_NAME="Alpine Linux v3.19"\n' }, { name: 'lib/apk/db/installed', data: 'P:musl\nV:1.2.4_git20230717-r4\nA:x86_64\n\n' }, { name: 'app/node_modules/left-pad/package.json', data: '{"name":"left-pad","version":"1.3.0"}' }, { name: 'app/node_modules/lodash/package.json', data: '{"name":"lodash","version":"4.17.20"}' }, { name: 'app/node_modules/chalk/package.json', data: '{"name":"chalk","version":"4.1.2"}' }]));
  const l2 = tarx([{ name: 'app/node_modules/left-pad/.wh.package.json', data: '' }, { name: 'app/node_modules/lodash/package.json', data: '{"name":"lodash","version":"4.17.21"}' }, { name: 'app/node_modules/.wh.chalk', data: '' }]);
  const docker = tarx([{ name: 'manifest.json', data: JSON.stringify([{ Config: 'c.json', RepoTags: ['demo:1'], Layers: ['l1/layer.tar', 'l2/layer.tar'] }]) }, { name: 'c.json', data: '{}' }, { name: 'l1/layer.tar', data: l1 }, { name: 'l2/layer.tar', data: l2 }]);
  const d = await data('sbom', { target: put('img/docker.tar', docker) });
  assert.equal(d.fichier.nature, 'image de conteneur');
  assert.equal(d.fichier.systeme, 'Alpine Linux v3.19');
  const names = d.liste.map((r: any) => `${r.composant}@${r.version}`);
  assert.ok(names.includes('lodash@4.17.21') && !names.includes('lodash@4.17.20'), 'la couche du dessus remplace');
  assert.ok(!names.some((n: string) => n.startsWith('left-pad')), 'fichier retiré par une marque .wh.');
  assert.ok(!names.some((n: string) => n.startsWith('chalk')), 'dossier entier retiré par une marque .wh.');
  assert.ok(names.includes('musl@1.2.4_git20230717-r4'));
  // Même image en disposition OCI (index.json, blobs)
  const blob = (b: Buffer) => [`sha256:${sha(b)}`, `blobs/sha256/${sha(b)}`] as const, [d1, p1] = blob(l1), [d2, p2] = blob(l2), man = Buffer.from(JSON.stringify({ schemaVersion: 2, layers: [{ digest: d1 }, { digest: d2 }] })), [dm, pm] = blob(man);
  const oci = tarx([{ name: 'oci-layout', data: '{"imageLayoutVersion":"1.0.0"}' }, { name: 'index.json', data: JSON.stringify({ schemaVersion: 2, manifests: [{ digest: dm }] }) }, { name: pm, data: man }, { name: p1, data: l1 }, { name: p2, data: l2 }]);
  const o = await data('sbom', { target: put('img/oci.tar', oci) });
  assert.deepEqual(o.liste.map((r: any) => `${r.composant}@${r.version}`).sort(), names.sort());
  // Image compressée (.tar.gz)
  assert.equal((await data('sbom', { target: put('img/docker.tar.gz', gzipSync(docker)) })).composants, d.composants);
});

test('sbom : paquet .deb seul (identité, version de Debian, fichiers à lui) et dossier (chemins de la machine jamais exportés)', async () => {
  const control = gzipSync(tarx([{ name: './control', data: 'Package: python3-demo\nVersion: 1.0-1+deb12u1\nArchitecture: all\nSource: python-demo\nMaintainer: Équipe <team@example.org>\n' }]));
  const dataTar = gzipSync(tarx([{ name: './usr/lib/python3/dist-packages/demo-1.0.dist-info/METADATA', data: 'Name: demo\nVersion: 1.0\n' }, { name: './usr/bin/demo', data: elfWith('OpenSSL 3.0.11 19 Sep 2023') }]));
  const deb = ar([['debian-binary', Buffer.from('2.0\n')], ['control.tar.gz', control], ['data.tar.gz', dataTar]]);
  const d = await data('sbom', { target: put('pkg/python3-demo_1.0-1+deb12u1_all.deb', deb) });
  assert.equal(d.fichier.nom, 'python3-demo'); assert.equal(d.fichier.version, '1.0-1+deb12u1'); assert.equal(d.fichier.nature, 'paquet Debian (.deb)');
  assert.ok(!('editeur' in d.fichier), 'le mainteneur n’est pas un éditeur');
  assert.deepEqual(d.liste.map((r: any) => r.composant), ['demo'], 'la chaîne de version du binaire du paquet désigne le paquet');
  assert.match(d.liste[0].origine, /installé par le paquet python3-demo/);
  const pk = archiveComponents(openArchive(deb, 'ar', 'x.deb')!, 'x.deb').pkg!;
  assert.deepEqual(pk.osv, { name: 'python-demo', ecosystem: 'Debian:12' });
  // Dossier : système extrait
  // (« : » est interdit dans un nom de fichier Windows : libssl3.list, forme aussi valide sous Debian)
  const root = join(home, 'rootfs-' + Date.now());
  for (const e of DEBIAN) { if (e.link !== undefined) continue; const f = join(root, e.name.replace(':amd64', '')); mkdirSync(join(f, '..'), { recursive: true }); writeFileSync(f, e.data ?? ''); }
  const f = await data('sbom', { path: root });
  assert.equal(f.dossier.systeme, 'Debian GNU/Linux 12 (bookworm)');
  assert.equal(f.dossier.fichiers, 8);
  assert.ok(!f.liste.some((r: any) => r.composant === 'openssl' && r.version === '3.0.11'));
  const bom = await text('sbom', { path: root, format: 'cyclonedx' });
  assert.ok(!bom.includes(home) && !bom.includes(home.replace(/\\/g, '/')) && !bom.includes(home.replace(/\\/g, '\\\\')), 'aucun chemin de la machine dans l’export');
  rmSync(root, { recursive: true, force: true });
});

test('rien d’ignoré en silence : entrées illisibles, archives trop profondes, avis sans détail — comptés et dits', async () => {
  // JAR dans un JAR dans un JAR dans un JAR : le quatrième niveau n'est pas ouvert, et c'est dit
  let jar = (await import('./helpers.ts')).zip({ 'META-INF/maven/g/deep/pom.properties': 'groupId=g\nartifactId=deep\nversion=4\n' });
  for (let i = 4; i >= 1; i--) jar = (await import('./helpers.ts')).zip({ [`lib/l${i}.jar`]: jar, [`META-INF/maven/g/l${i}/pom.properties`]: `groupId=g\nartifactId=l${i}\nversion=${i}\n` });
  const broken = { path: 'bin/abime', size: 4096, read: () => { throw new Error('lecture impossible'); } };
  const r = archiveComponents({ type: 'zip', notes: [], entries: [...openArchive(jar, 'zip', 'x.jar')!.entries, broken as any] }, 'x.jar');
  // l1 (niveau 0) … l4 (niveau 3) lus ; l'archive du niveau 4 ne l'est pas
  assert.deepEqual(r.comps.map((c) => c.name).sort(), ['l1', 'l2', 'l3', 'l4']);
  assert.ok(r.notes.includes('1 archive(s) imbriquée(s) au-delà de 3 niveaux non ouverte(s)'), JSON.stringify(r.notes));
  assert.ok(r.notes.some((n) => /^1 fichier\(s\) ou entrée\(s\) illisible/.test(n)), JSON.stringify(r.notes));
  // OSV : un avis dont le détail ne vient pas est compté
  const fake = (async (url: string | URL | Request, init?: RequestInit) => (String(url).endsWith('/querybatch') ? new Response(JSON.stringify({ results: JSON.parse(String(init!.body)).queries.map(() => ({ vulns: [{ id: 'GHSA-xxxx' }] })) })) : new Response('panne', { status: 503 }))) as typeof fetch;
  const o = await osvLookup([{ type: 'library', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', source: 'npm', where: 'x' }], undefined, fake);
  assert.equal(o.failed, 1);
  assert.deepEqual(o.vulns.get('pkg:npm/lodash@4.17.20')!.map((v) => v.id), ['GHSA-xxxx']);
});

test('dedupe : un composant, une entrée, tous ses emplacements', () => {
  const c = (where: string, extra: Partial<Component> = {}): Component => ({ type: 'library', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', source: 'npm (package.json)', where, ...extra });
  const l = dedupe([c('a!node_modules/lodash'), c('b!node_modules/lodash'), { ...c('c'), purl: undefined }]);
  assert.equal(l.length, 1);
  assert.deepEqual(l[0].also, ['b!node_modules/lodash', 'c']);
  // Paquets du système : architecture distincte, entrées distinctes
  const deb = (arch: string): Component => ({ type: 'library', name: 'libc6', version: '2.36-9', purl: `pkg:deb/debian/libc6@2.36-9?arch=${arch}`, source: 'paquet Debian (dpkg)', where: 'x' });
  assert.equal(dedupe([deb('amd64'), deb('i386')]).length, 2);
});
