// ELF memory dumps, damaged registry hives and EVTX logs, mitmproxy, Fiddler and qlog captures, dependency manifests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { call, cat, data, put, u16, u32, u64, zip } from './helpers.ts';

/**
 * Hostile hive: the subkey list of “ROOT” and of “A” contains A and ROOT themselves (loop); A carries a
 *  200-byte binary value. The old walk (depth 512, two children) never finished.
 */
function loopHive(): Buffer {
  const b = Buffer.alloc(8192);
  b.write('regf', 0, 'latin1'); b.writeUInt32LE(0x20, 36);
  const nk = (off: number, name: string, subOff: number, vals: number, valOff: number) => { const p = 4096 + off + 4; b.write('nk', p, 'latin1'); b.writeUInt16LE(0x20, p + 2); b.writeUInt32LE(2, p + 20); b.writeUInt32LE(subOff, p + 28); b.writeUInt32LE(vals, p + 36); b.writeUInt32LE(valOff, p + 40); b.writeUInt16LE(name.length, p + 72); b.write(name, p + 76, 'latin1'); };
  nk(0x20, 'ROOT', 0x100, 0, 0xffffffff);
  nk(0x200, 'A', 0x100, 1, 0x300);
  const l = 4096 + 0x104; b.write('lf', l, 'latin1'); b.writeUInt16LE(2, l + 2); b.writeUInt32LE(0x200, l + 4); b.writeUInt32LE(0x20, l + 12);
  b.writeUInt32LE(0x320, 4096 + 0x304);
  const v = 4096 + 0x324; b.write('vk', v, 'latin1'); b.writeUInt16LE(4, v + 2); b.writeUInt32LE(200, v + 4); b.writeUInt32LE(0x400, v + 8); b.writeUInt32LE(3, v + 12); b.writeUInt16LE(1, v + 16); b.write('Blob', v + 20, 'latin1');
  for (let i = 0; i < 200; i++) b[4096 + 0x404 + i] = i;
  return b;
}

test('windows_artifact: self-containing hive (loop) walked once, cut values announced, value= gives the whole', async () => {
  const f = put('loop.hiv', loopHive());
  const s = await call('windows_artifact', { target: f, filter: 'zzz' });
  assert.deepEqual(s.data, []);
  assert.deepEqual(s.limits, ['3 already-traversed keys met again (loop in the hive): not traversed again']);
  const all = await call('windows_artifact', { target: f, filter: '.', limit: 1 });
  assert.equal(all.data.length, 1);
  assert.ok(all.limits.includes('2 items in all (offset/limit)'), all.limits.join(' | ')); // key A and its value
  const k = await call('windows_artifact', { target: f, key: 'A' });
  assert.equal(k.data.values[0].data.length, 240);
  assert.match(k.limits.join(' | '), /1 value partly shown .* value=<name> gives the whole data/);
  const v = await data('windows_artifact', { target: f, key: 'A', value: 'blob' });
  assert.deepEqual([v.value, v.type, v.bytes, v.data.length, v.data.slice(0, 8)], ['Blob', 'REG_BINARY', 200, 400, '00010203']);
  await assert.rejects(call('windows_artifact', { target: f, key: 'A', value: 'missing' }), /Value not found/);
});

test('windows_artifact: damaged EVTX — blocks without a signature, records not reached and trailing bytes announced', async () => {
  const hdr = Buffer.alloc(4096); hdr.write('ElfFile\0', 0, 'latin1');
  const c1 = Buffer.alloc(65536); c1.write('ElfChnk\0', 0, 'latin1'); c1.writeBigUInt64LE(1n, 24); c1.writeBigUInt64LE(3n, 32);
  const r = await call('windows_artifact', { target: put('damaged.evtx', Buffer.concat([hdr, c1, Buffer.alloc(65536), Buffer.alloc(65536, 0x41), Buffer.alloc(100, 7)])) });
  assert.deepEqual(r.data, []);
  assert.deepEqual(r.limits, ['3 EVTX records announced by the block header but not reached (damaged block)', '1 64 KiB EVTX blocks without a signature (damaged)', '100 bytes at the end of the file outside a complete block']);
});

/** Built x86-64 memory dump: one thread, two modules, a stack with a frame chain. */
function coreFile(): Buffer {
  const note = (ty: number, d: Buffer) => cat(u32(5), u32(d.length), u32(ty), 'CORE\0\0\0\0', d, Buffer.alloc((4 - (d.length % 4)) % 4));
  const regs = Array.from({ length: 27 }, () => 0n);
  regs[4] = 0x7ffc0000n; regs[16] = 0x401234n; regs[19] = 0x7ffbfff0n; regs[10] = 0x2an;
  const prstatus = cat(u32(11), u32(0), u32(0), u16(11), u16(0), u64(0), u64(0), u32(4242), u32(1), u32(1), u32(1), Buffer.alloc(64), Buffer.concat(regs.map((r) => u64(r))), u64(1));
  const psinfo = Buffer.alloc(136); psinfo[1] = 0x52; psinfo.writeUInt32LE(1000, 16); psinfo.writeUInt32LE(1000, 20); psinfo.writeUInt32LE(4242, 24); psinfo.writeUInt32LE(1, 28); psinfo.write('myprog', 40); psinfo.write('./myprog --test', 56);
  const siginfo = Buffer.alloc(128); siginfo.writeInt32LE(11, 0); siginfo.writeInt32LE(1, 8); siginfo.writeBigUInt64LE(0xdeadn, 16);
  const files = cat(u64(2), u64(4096), u64(0x400000), u64(0x402000), u64(0), u64(0x7f0000000000n), u64(0x7f0000010000n), u64(1), '/opt/myprog\0/lib/libc.so.6\0');
  const notes = Buffer.concat([note(1, prstatus), note(3, psinfo), note(0x53494749, siginfo), note(6, cat(u64(6), u64(4096), u64(9), u64(0x401000), u64(0), u64(0))), note(0x46494c45, files)]);
  const stack = Buffer.alloc(0x100); stack.writeBigUInt64LE(0x7ffc0040n, 0x10); stack.writeBigUInt64LE(0x401500n, 0x18); stack.writeBigUInt64LE(0n, 0x50); stack.writeBigUInt64LE(0x7f0000000123n, 0x58);
  const seg = [[4, 4, 0x200, 0, notes.length, notes.length], [1, 5, 0x1000, 0x400000, 0x40, 0x2000], [1, 5, 0x1040, 0x7f0000000000, 0, 0x10000], [1, 6, 0x1100, 0x7ffbfff0, 0x100, 0x100]];
  const out = Buffer.alloc(0x1200);
  cat([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], Buffer.alloc(8), u16(4), u16(62), u32(1), u64(0), u64(64), u64(0), u32(0), u16(64), u16(56), u16(seg.length), u16(0), u16(0), u16(0)).copy(out);
  seg.forEach((s, i) => cat(u32(s[0]), u32(s[1]), u64(s[2]), u64(s[3]), u64(0), u64(s[4]), u64(s[5]), u64(4096)).copy(out, 64 + i * 56));
  notes.copy(out, 0x200); out.write('\x7fELF', 0x1000, 'latin1'); stack.copy(out, 0x1100);
  return out;
}

test('ELF memory dump: process, signal, registers, modules, stack', async () => {
  const r = await data('windows_artifact', { target: put('core.4242', coreFile()) });
  assert.equal(r.process.name, 'myprog');
  assert.equal(r.process.command, './myprog --test');
  assert.equal(r.process.pid, 4242);
  assert.equal(r.signal.name, 'SIGSEGV');
  assert.equal(r.signal.address, '0xdead');
  assert.match(r.signal.meaning, /not mapped/);
  assert.equal(r.faulting_thread.registers.rip, '0x401234');
  assert.equal(r.faulting_thread.pc_in, 'myprog + 0x1234');
  assert.deepEqual(r.faulting_thread.call_stack, ['0x401500 myprog + 0x1500', '0x7f0000000123 libc.so.6 + 0x1123']);
  assert.equal(r.modules.length, 2);
  assert.equal(r.auxv.ENTRY, '0x401000');
});

/** Minimal tnetstring serializer. */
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
test('mitmproxy capture', async () => {
  const B = Buffer.from, flow = (path: string, status: number) => tn({ version: 21, type: 'http', intercepted: false, client_conn: { address: ['127.0.0.1', 1] }, request: { method: B('GET'), scheme: B('https'), host: 'api.example.org', port: 443, path: B(path), http_version: B('HTTP/2.0'), headers: [[B('accept'), B('application/json')]], content: B(''), timestamp_start: 1700000000.5 }, response: { status_code: status, reason: B('OK'), headers: [[B('content-type'), B('application/json')]], content: B('{}'), timestamp_end: 1700000000.75 } });
  const p = put('flows.mitm', Buffer.concat([flow('/v1/a', 200), flow('/v1/b', 404)]));
  assert.equal((await data('identify', { target: p })).type.split(' ')[0], 'mitm');
  const r = await data('har', { target: p });
  assert.equal(r.requests, 2);
  assert.deepEqual(r.hosts, [{ host: 'api.example.org', requests: 2 }]);
  const l = await data('har', { target: p, filter: '/b$' });
  assert.equal(l[0].status, 404);
});
test('Fiddler SAZ archive', async () => {
  const p = put('s.saz', zip({ 'raw/1_c.txt': 'POST /login HTTP/1.1\r\nHost: example.org\r\nContent-Type: text/plain\r\n\r\nabc', 'raw/1_s.txt': 'HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Type: text/html\r\n\r\n<p>', 'raw/1_m.xml': '<Session><SessionTimers ClientBeginRequest="2024-01-01T00:00:00Z" ClientDoneResponse="2024-01-01T00:00:01Z"/></Session>' }));
  const r = await data('har', { target: p });
  assert.equal(r.requests, 1);
  const l = await data('har', { target: p, filter: 'login' });
  assert.equal(l[0].method, 'POST'); assert.equal(l[0].status, 302); assert.equal(l[0].ms, 1000);
});
test('qlog trace', async () => {
  const j = { qlog_version: '0.3', title: 'test', traces: [{ vantage_point: { type: 'client' }, events: [{ time: 1, name: 'transport:packet_sent', data: { header: { packet_type: 'initial', version: '00000001' }, raw: { length: 1200 }, frames: [{ frame_type: 'crypto' }] } }, { time: 2, name: 'http:frame_created', data: { stream_id: 0, frame: { frame_type: 'headers', headers: [{ name: ':method', value: 'GET' }, { name: ':path', value: '/x' }, { name: ':authority', value: 'a.b' }, { name: ':scheme', value: 'https' }] } } }] }] };
  const r = await data('har', { target: put('t.qlog', JSON.stringify(j)) });
  assert.equal(r.traces[0].packets.sent, 1);
  assert.equal(r.traces[0].packets.bytes_sent, 1200);
  assert.equal(r.traces[0].http3[0].url, 'https://a.b/x');
});
test('manifests: Maven, Gradle, Cargo, Go, lock files, SBOM', async () => {
  const pom = await data('package', { target: put('pom.xml', '<?xml version="1.0"?><project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>org.x</groupId><artifactId>y</artifactId><version>1.2</version><properties><v.j>2.9</v.j></properties><dependencies><dependency><groupId>com.j</groupId><artifactId>k</artifactId><version>${v.j}</version><scope>test</scope></dependency></dependencies></project>') });
  assert.equal(pom.name, 'org.x:y'); assert.deepEqual(pom.dependencies[0], { name: 'com.j:k', version: '2.9', scope: 'test' });
  const gm = await data('package', { target: put('a.module', JSON.stringify({ formatVersion: '1.1', component: { group: 'g', module: 'm', version: '3' }, variants: [{ name: 'api', dependencies: [{ group: 'a', module: 'b', version: { requires: '1' } }], files: [] }] })) });
  assert.deepEqual(gm.variants[0].dependencies, ['a:b:1']);
  const cg = await data('package', { target: put('Cargo.toml', '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nserde = { version = "1.0", features = ["derive"] }\nlibc = "0.2"\n\n[dev-dependencies]\ntempfile = "3"\n') });
  assert.deepEqual(cg.dependencies.map((d: any) => `${d.name} ${d.version}`), ['serde 1.0', 'libc 0.2']);
  const go = await data('package', { target: put('go.mod', 'module ex.org/m\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/sys v0.20.0\n\tgithub.com/a/b v1.0.0 // indirect\n)\n') });
  assert.equal(go.dependencies.length, 2); assert.equal(go.dependencies[1].scope, 'indirect');
  const lock = await data('package', { target: put('Cargo.lock', '[[package]]\nname = "libc"\nversion = "0.2.150"\nsource = "registry+https://x"\n') });
  assert.deepEqual(lock.dependencies[0], { name: 'libc', version: '0.2.150', scope: 'registry' });
  const sb = await data('package', { target: put('bom.json', JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [{ type: 'library', name: 'z', version: '9' }] })) });
  assert.equal(sb.dependencies[0].name, 'z');
});
