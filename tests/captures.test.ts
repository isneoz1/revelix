// Vidages mémoire ELF, captures mitmproxy, Fiddler, qlog, manifestes de dépendances.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cat, data, put, u16, u32, u64, zip } from './helpers.ts';

/** Vidage mémoire x86-64 fabriqué : un fil, deux modules, une pile avec chaîne de cadres. */
function coreFile(): Buffer {
  const note = (ty: number, d: Buffer) => cat(u32(5), u32(d.length), u32(ty), 'CORE\0\0\0\0', d, Buffer.alloc((4 - (d.length % 4)) % 4));
  const regs = Array.from({ length: 27 }, () => 0n);
  regs[4] = 0x7ffc0000n; regs[16] = 0x401234n; regs[19] = 0x7ffbfff0n; regs[10] = 0x2an;
  const prstatus = cat(u32(11), u32(0), u32(0), u16(11), u16(0), u64(0), u64(0), u32(4242), u32(1), u32(1), u32(1), Buffer.alloc(64), Buffer.concat(regs.map((r) => u64(r))), u64(1));
  const psinfo = Buffer.alloc(136); psinfo[1] = 0x52; psinfo.writeUInt32LE(1000, 16); psinfo.writeUInt32LE(1000, 20); psinfo.writeUInt32LE(4242, 24); psinfo.writeUInt32LE(1, 28); psinfo.write('monprog', 40); psinfo.write('./monprog --essai', 56);
  const siginfo = Buffer.alloc(128); siginfo.writeInt32LE(11, 0); siginfo.writeInt32LE(1, 8); siginfo.writeBigUInt64LE(0xdeadn, 16);
  const files = cat(u64(2), u64(4096), u64(0x400000), u64(0x402000), u64(0), u64(0x7f0000000000n), u64(0x7f0000010000n), u64(1), '/opt/monprog\0/lib/libc.so.6\0');
  const notes = Buffer.concat([note(1, prstatus), note(3, psinfo), note(0x53494749, siginfo), note(6, cat(u64(6), u64(4096), u64(9), u64(0x401000), u64(0), u64(0))), note(0x46494c45, files)]);
  const stack = Buffer.alloc(0x100); stack.writeBigUInt64LE(0x7ffc0040n, 0x10); stack.writeBigUInt64LE(0x401500n, 0x18); stack.writeBigUInt64LE(0n, 0x50); stack.writeBigUInt64LE(0x7f0000000123n, 0x58);
  const seg = [[4, 4, 0x200, 0, notes.length, notes.length], [1, 5, 0x1000, 0x400000, 0x40, 0x2000], [1, 5, 0x1040, 0x7f0000000000, 0, 0x10000], [1, 6, 0x1100, 0x7ffbfff0, 0x100, 0x100]];
  const out = Buffer.alloc(0x1200);
  cat([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], Buffer.alloc(8), u16(4), u16(62), u32(1), u64(0), u64(64), u64(0), u32(0), u16(64), u16(56), u16(seg.length), u16(0), u16(0), u16(0)).copy(out);
  seg.forEach((s, i) => cat(u32(s[0]), u32(s[1]), u64(s[2]), u64(s[3]), u64(0), u64(s[4]), u64(s[5]), u64(4096)).copy(out, 64 + i * 56));
  notes.copy(out, 0x200); out.write('\x7fELF', 0x1000, 'latin1'); stack.copy(out, 0x1100);
  return out;
}

test('vidage mémoire ELF : processus, signal, registres, modules, pile', async () => {
  const r = await data('windows_artifact', { target: put('core.4242', coreFile()) });
  assert.equal(r.processus.nom, 'monprog');
  assert.equal(r.processus.commande, './monprog --essai');
  assert.equal(r.processus.pid, 4242);
  assert.equal(r.signal.nom, 'SIGSEGV');
  assert.equal(r.signal.adresse, '0xdead');
  assert.match(r.signal.sens, /non projetée/);
  assert.equal(r.fil_fautif.registres.rip, '0x401234');
  assert.equal(r.fil_fautif.pc_dans, 'monprog + 0x1234');
  assert.deepEqual(r.fil_fautif.pile_appels, ['0x401500 monprog + 0x1500', '0x7f0000000123 libc.so.6 + 0x1123']);
  assert.equal(r.modules.length, 2);
  assert.equal(r.auxv.ENTRY, '0x401000');
});

/** Sérialiseur tnetstring minimal. */
const tn = (v: any): Buffer => {
  const f = (b: Buffer, t: string) => Buffer.concat([Buffer.from(`${b.length}:`), b, Buffer.from(t)]);
  if (v === null) return f(Buffer.alloc(0), '~');
  if (typeof v === 'boolean') return f(Buffer.from(String(v)), '!');
  if (typeof v === 'number') return f(Buffer.from(String(v)), Number.isInteger(v) ? '#' : '^');
  if (Buffer.isBuffer(v)) return f(v, ',');
  if (typeof v === 'string') return f(Buffer.from(v), ';');
  if (Array.isArray(v)) return f(Buffer.concat(v.map(tn)), ']');
  return f(Buffer.concat(Object.entries(v).flatMap(([k, x]) => [tn(k), tn(x)])), '}');
};
test('capture mitmproxy', async () => {
  const B = Buffer.from, flow = (path: string, status: number) => tn({ version: 21, type: 'http', intercepted: false, client_conn: { address: ['127.0.0.1', 1] }, request: { method: B('GET'), scheme: B('https'), host: 'api.exemple.org', port: 443, path: B(path), http_version: B('HTTP/2.0'), headers: [[B('accept'), B('application/json')]], content: B(''), timestamp_start: 1700000000.5 }, response: { status_code: status, reason: B('OK'), headers: [[B('content-type'), B('application/json')]], content: B('{}'), timestamp_end: 1700000000.75 } });
  const p = put('flows.mitm', Buffer.concat([flow('/v1/a', 200), flow('/v1/b', 404)]));
  assert.equal((await data('identify', { target: p })).type.split(' ')[0], 'mitm');
  const r = await data('har', { target: p });
  assert.equal(r.requetes, 2);
  assert.deepEqual(r.hotes, [{ hote: 'api.exemple.org', requetes: 2 }]);
  const l = await data('har', { target: p, filter: '/b$' });
  assert.equal(l[0].statut, 404);
});
test('archive Fiddler SAZ', async () => {
  const p = put('s.saz', zip({ 'raw/1_c.txt': 'POST /login HTTP/1.1\r\nHost: exemple.org\r\nContent-Type: text/plain\r\n\r\nabc', 'raw/1_s.txt': 'HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Type: text/html\r\n\r\n<p>', 'raw/1_m.xml': '<Session><SessionTimers ClientBeginRequest="2024-01-01T00:00:00Z" ClientDoneResponse="2024-01-01T00:00:01Z"/></Session>' }));
  const r = await data('har', { target: p });
  assert.equal(r.requetes, 1);
  const l = await data('har', { target: p, filter: 'login' });
  assert.equal(l[0].methode, 'POST'); assert.equal(l[0].statut, 302); assert.equal(l[0].ms, 1000);
});
test('trace qlog', async () => {
  const j = { qlog_version: '0.3', title: 'essai', traces: [{ vantage_point: { type: 'client' }, events: [{ time: 1, name: 'transport:packet_sent', data: { header: { packet_type: 'initial', version: '00000001' }, raw: { length: 1200 }, frames: [{ frame_type: 'crypto' }] } }, { time: 2, name: 'http:frame_created', data: { stream_id: 0, frame: { frame_type: 'headers', headers: [{ name: ':method', value: 'GET' }, { name: ':path', value: '/x' }, { name: ':authority', value: 'a.b' }, { name: ':scheme', value: 'https' }] } } }] }] };
  const r = await data('har', { target: put('t.qlog', JSON.stringify(j)) });
  assert.equal(r.traces[0].paquets.envoyes, 1);
  assert.equal(r.traces[0].paquets.octets_envoyes, 1200);
  assert.equal(r.traces[0].http3[0].url, 'https://a.b/x');
});
test('manifestes : Maven, Gradle, Cargo, Go, verrous, SBOM', async () => {
  const pom = await data('package', { target: put('pom.xml', '<?xml version="1.0"?><project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>org.x</groupId><artifactId>y</artifactId><version>1.2</version><properties><v.j>2.9</v.j></properties><dependencies><dependency><groupId>com.j</groupId><artifactId>k</artifactId><version>${v.j}</version><scope>test</scope></dependency></dependencies></project>') });
  assert.equal(pom.nom, 'org.x:y'); assert.deepEqual(pom.dependances[0], { nom: 'com.j:k', version: '2.9', portee: 'test' });
  const gm = await data('package', { target: put('a.module', JSON.stringify({ formatVersion: '1.1', component: { group: 'g', module: 'm', version: '3' }, variants: [{ name: 'api', dependencies: [{ group: 'a', module: 'b', version: { requires: '1' } }], files: [] }] })) });
  assert.deepEqual(gm.variantes[0].dependances, ['a:b:1']);
  const cg = await data('package', { target: put('Cargo.toml', '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nserde = { version = "1.0", features = ["derive"] }\nlibc = "0.2"\n\n[dev-dependencies]\ntempfile = "3"\n') });
  assert.deepEqual(cg.dependances.map((d: any) => `${d.nom} ${d.version}`), ['serde 1.0', 'libc 0.2']);
  const go = await data('package', { target: put('go.mod', 'module ex.org/m\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/sys v0.20.0\n\tgithub.com/a/b v1.0.0 // indirect\n)\n') });
  assert.equal(go.dependances.length, 2); assert.equal(go.dependances[1].portee, 'indirecte');
  const lock = await data('package', { target: put('Cargo.lock', '[[package]]\nname = "libc"\nversion = "0.2.150"\nsource = "registry+https://x"\n') });
  assert.deepEqual(lock.dependances[0], { nom: 'libc', version: '0.2.150', portee: 'registre' });
  const sb = await data('package', { target: put('bom.json', JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [{ type: 'library', name: 'z', version: '9' }] })) });
  assert.equal(sb.dependances[0].nom, 'z');
});
