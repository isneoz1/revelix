// Generates engines/types/win32.json.gz from the .winmd files (windows-bindgen, MIT/Apache-2.0).
// Usage: node scripts/gen-win32.ts Windows.Win32.winmd Windows.Wdk.winmd
import { readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { DotNet, type NetType } from '../src/managed/dotnet.ts';

const F: Record<string, string> = {}, T: Record<string, string> = {}, DLL: Record<string, string> = {};
const C: Record<string, Record<string, number>> = {};
const PR: Record<string, string> = { void: 'void', bool: 'bool', char: 'wchar_t', sbyte: 'schar', byte: 'uchar', short: 'short', ushort: 'ushort', int: 'int', uint: 'uint', long: 'longlong', ulong: 'ulonglong', float: 'float', double: 'double', nint: 'intptr_t', nuint: 'uintptr_t', string: 'wchar_t *', object: 'void *', Guid: 'GUID' };
const SPECIAL: Record<string, string> = { PSTR: 'typedef char *PSTR;', PWSTR: 'typedef wchar_t *PWSTR;', BSTR: 'typedef wchar_t *BSTR;', GUID: 'struct GUID { uint Data1; ushort Data2; ushort Data3; uchar Data4[8]; };' };
for (const f of process.argv.slice(2)) {
  const n = new DotNet(readFileSync(f));
  // SupportedArchitectureAttribute: 1 = x86, 2 = x64, 4 = arm64
  const arch = new Map<string, number>();
  for (const r of n.tables[12]) {
    const p = r[0], m = r[1];
    if (m[0] !== 10) continue;
    const mr = n.tables[10][m[1] - 1];
    if (!mr || !/SupportedArchitectureAttribute$/.test(n.typeName(mr[0][0], mr[0][1]))) continue;
    const b = n.blob(r[2]);
    if (b.length >= 6) arch.set(`${p[0]}:${p[1]}`, b.readInt32LE(2));
  }
  const byFull = new Map<string, NetType>(), byEnd = new Map<string, NetType>();
  for (const t of n.types) { if (!byFull.has(t.full)) byFull.set(t.full, t); if (!t.declaring && !byEnd.has(t.name)) byEnd.set(t.name, t); }
  const cname = (t: NetType): string => (t.declaring ? `${cname(byFull.get(t.declaring)!)}_${t.name}` : t.name);
  const ty = (s: string, owner?: NetType): { pre: string; arr: string } => {
    let arr = '';
    for (let m: RegExpMatchArray | null; (m = s.match(/\[(\d*),*\]$/)); s = s.slice(0, m.index)) arr = `[${m[1] || 1}]` + arr;
    let stars = '';
    for (;;) { if (s.endsWith('*')) { stars += '*'; s = s.slice(0, -1); } else if (s.startsWith('ref ')) { stars += '*'; s = s.slice(4); } else break; }
    let base = PR[s];
    if (!base) {
      const g = byFull.get(s) ?? byFull.get('System.' + s) ?? (owner ? byFull.get(`${owner.full}.${s}`) : undefined);
      base = g ? cname(g) : s.split('.').pop()!.replace(/<.*/, '');
      if (g?.kind === 'interface' || (!g && byEnd.get(base)?.kind === 'interface')) base += ' *';
      if (base === 'Guid') base = 'GUID';
    }
    return { pre: `${base} ${stars}`, arr };
  };
  const decl = (s: string, name: string, owner?: NetType) => { const { pre, arr } = ty(s, owner); return `${pre}${name}${arr}`; };
  const id = (s: string) => s.replace(/\W/g, '_').replace(/^(?=\d)/, '_');
  // Nested types by the row of the type that holds them: a structure that differs by processor exists several times under one name
  const kids = new Map<NetType, NetType[]>();
  for (const [inner, outer] of n.tables[41]) { const k = n.types[inner - 1], o = n.types[outer - 1]; if (k && o) kids.set(o, [...(kids.get(o) ?? []), k]); }
  const structText = (t: NetType): string => {
    const pre = (kids.get(t) ?? []).filter((k) => k.kind === 'struct').map(structText).join('');
    const fs = t.fields.filter((x) => !x.isStatic);
    const union = (t.flags & 0x18) === 0x10 && fs.length > 0 && fs.every((x) => (x.offset ?? 0) === 0);
    const pack = t.layout?.pack;
    return `${pre}${pack ? `\n#pragma pack(push, ${pack})\n` : ''}${union ? 'union' : 'struct'} ${cname(t)} { ${fs.map((x) => decl(x.type, id(x.name), t) + ';').join(' ') || 'uchar _empty;'} };${pack ? '\n#pragma pack(pop)\n' : ''}`;
  };
  n.types.forEach((t, i) => {
    if (t.declaring || t.name === '<Module>') return;
    const a = arch.get(`2:${i + 1}`);
    const put = (name: string, text: string) => {
      if (a !== undefined && a !== 7) { if (a & 1) T[name + '@32'] ??= text; if (a & 2) T[name + '@64'] ??= text; if (a & 4) T[name + '@arm64'] ??= text; } else T[name] ??= text;
    };
    if (t.name === 'Apis') {
      for (const m of t.methods) {
        if (!m.pinvoke) continue;
        const ma = arch.get(`6:${m.token & 0xffffff}`);
        // ImplMap: 0x200 is the C convention; a signature that begins with 5 has a variable argument list
        const c = (m.pinvoke.flags >> 8 & 7) === 2 ? '__cdecl ' : '', more = (n.blob(n.tables[6][(m.token & 0xffffff) - 1][4])[0] & 15) === 5 ? ['...'] : [];
        const text = `${decl(m.ret, c + id(m.name))}(${[...m.params.map((p) => decl(p.type, id(p.name))), ...more].join(', ') || 'void'});`;
        const key = ma !== undefined && ma !== 7 ? (ma & 2 ? m.name : m.name + (ma & 1 ? '@32' : '@arm64')) : m.name;
        F[key] ??= text;
        DLL[m.name] ??= m.pinvoke.module.toLowerCase();
      }
      for (const fl of t.fields) {
        if (fl.literal === undefined) continue;
        const v = Number(fl.literal);
        if (!Number.isInteger(v)) continue;
        const g = /^(WM|ERROR|STATUS|IOCTL|FSCTL)_/.exec(fl.name)?.[1] ?? (/^(E|S|CO_E|RPC_E)_/.test(fl.name) ? 'HRESULT' : '');
        if (g) (C[g] ??= {})[fl.name] = v;
      }
      return;
    }
    if (SPECIAL[t.name]) { T[t.name] = SPECIAL[t.name]; return; }
    if (t.kind === 'enum') {
      const u = t.fields.find((x) => x.name === 'value__')?.type ?? 'int';
      const vals = t.fields.filter((x) => x.literal !== undefined);
      put(t.name, `enum ${t.name} : ${PR[u] ?? 'int'} { ${vals.map((x) => `${id(x.name)} = ${x.literal}`).join(', ')} };`);
      for (const x of vals) { const v = Number(x.literal); if (/^(ERROR|STATUS)_/.test(x.name) && Number.isInteger(v)) (C[x.name.split('_')[0]] ??= {})[x.name] = v; }
    } else if (t.kind === 'delegate') {
      const inv = t.methods.find((m) => m.name === 'Invoke');
      if (inv) put(t.name, `typedef ${ty(inv.ret).pre}(*${t.name})(${inv.params.map((p) => decl(p.type, id(p.name))).join(', ') || 'void'});`);
    } else if (t.kind === 'interface') {
      const chain: NetType[] = [];
      for (let x: NetType | undefined = t; x && chain.length < 20;) { chain.unshift(x); const b: string | undefined = x.ifaces[0]; x = b ? byFull.get(b) ?? byFull.get('System.' + b) ?? byEnd.get(b.split('.').pop()!) : undefined; }
      const ms: string[] = [];
      for (const x of chain) for (const m of x.methods) { let k = id(m.name); while (ms.includes(k)) k += '_'; ms.push(k); }
      T[t.name] ??= ms.length ? `struct ${t.name}Vtbl { ${ms.map((m) => `void *${m};`).join(' ')} }; struct ${t.name} { struct ${t.name}Vtbl *lpVtbl; };` : `struct ${t.name} { void *lpVtbl; };`;
    } else if (t.kind === 'struct') {
      const fs = t.fields.filter((x) => !x.isStatic);
      if (fs.length === 1 && fs[0].name === 'Value') put(t.name, `typedef ${decl(fs[0].type, t.name)};`);
      else if (fs.length) put(t.name, structText(t));
    }
  });
}
for (const [k, v] of Object.entries(SPECIAL)) T[k] = v;
// Historical SDK aliases
for (const [k, v] of Object.entries({ DWORD: 'uint', WORD: 'ushort', BYTE: 'uchar', LONG: 'int', ULONG: 'uint', USHORT: 'ushort', UCHAR: 'uchar', QWORD: 'ulonglong', LONGLONG: 'longlong', ULONGLONG: 'ulonglong', INT: 'int', UINT: 'uint', CHAR: 'char', WCHAR: 'wchar_t', FLOAT: 'float', LPVOID: 'void *', PVOID: 'void *', LPCVOID: 'void *', LPSTR: 'char *', LPCSTR: 'char *', LPWSTR: 'wchar_t *', LPCWSTR: 'wchar_t *', LPDWORD: 'uint *', PDWORD: 'uint *', SIZE_T: 'uintptr_t', ULONG_PTR: 'uintptr_t', LONG_PTR: 'intptr_t', DWORD_PTR: 'uintptr_t', UINT_PTR: 'uintptr_t', INT_PTR: 'intptr_t', DWORD64: 'ulonglong', ULONG64: 'ulonglong', HKEY: 'void *', HGLOBAL: 'void *', HLOCAL: 'void *', ACCESS_MASK: 'uint', KPRIORITY: 'int' })) T[k] ??= `typedef ${v} ${k};`;
const json = JSON.stringify({ source: 'windows-bindgen 0.66.0 (Microsoft, MIT OR Apache-2.0)', f: F, t: T, dll: DLL, c: C });
writeFileSync(new URL('../engines/types/win32.json.gz', import.meta.url), gzipSync(json, { level: 9 }));
console.log(`functions ${Object.keys(F).length}, types ${Object.keys(T).length}, constants ${Object.values(C).reduce((a, x) => a + Object.keys(x).length, 0)}, JSON ${(json.length / 1e6).toFixed(1)} MB`);
for (const k of ['CreateFileW', 'NtCreateFile', 'MessageBoxA', 'RegOpenKeyExW']) console.log(F[k]);
for (const k of ['SECURITY_ATTRIBUTES', 'HANDLE', 'BOOL', 'IUnknown', 'WIN32_FIND_DATAW', 'INPUT', 'WNDPROC', 'CONTEXT@64']) console.log(k, '=>', T[k]?.slice(0, 260));
