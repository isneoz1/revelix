// Génère src/native/syscalltab.ts depuis les tables officielles : noyau Linux (étiquette donnée, 6.12 par défaut) et XNU.
// Seuls les numéros et les noms sont repris (faits) ; voir THIRD_PARTY_NOTICES.md.
// node scripts/gen-syscalls.mjs [v6.12]
import { writeFileSync } from 'node:fs';

const tag = process.argv[2] ?? 'v6.12', L = `https://raw.githubusercontent.com/torvalds/linux/${tag}/`;
const get = async (u) => { const r = await fetch(u); if (!r.ok) throw new Error(`${u} : ${r.status}`); return r.text(); };
/** Table « numéro abi nom … » du noyau, filtrée par ABI ; décalage ajouté au numéro (MIPS : 4000, 5000). */
const tbl = (text, abis, offset = 0) => {
  const m = new Map();
  for (const l of text.split('\n')) { const c = l.replace(/#.*/, '').trim().split(/\s+/); if (c.length < 3 || !/^\d+$/.test(c[0]) || !abis.includes(c[1])) continue; m.set(Number(c[0]) + offset, c[2]); }
  return m;
};
const generic = await get(L + 'scripts/syscall.tbl');
const tables = {
  'linux-x86_64': tbl(await get(L + 'arch/x86/entry/syscalls/syscall_64.tbl'), ['common', '64']),
  'linux-i386': tbl(await get(L + 'arch/x86/entry/syscalls/syscall_32.tbl'), ['i386']),
  'linux-arm': tbl(await get(L + 'arch/arm/tools/syscall.tbl'), ['common', 'eabi']),
  'linux-arm64': tbl(generic, ['common', '64', 'renameat', 'rlimit', 'memfd_secret']),
  'linux-riscv64': tbl(generic, ['common', '64', 'riscv', 'rlimit', 'memfd_secret']),
  'linux-loongarch64': tbl(generic, ['common', '64']),
  'linux-mips-o32': tbl(await get(L + 'arch/mips/kernel/syscalls/syscall_o32.tbl'), ['o32'], 4000),
  'linux-mips-n64': tbl(await get(L + 'arch/mips/kernel/syscalls/syscall_n64.tbl'), ['n64'], 5000),
  'linux-ppc64': tbl(await get(L + 'arch/powerpc/kernel/syscalls/syscall.tbl'), ['common', '64', 'nospu']),
  'linux-ppc32': tbl(await get(L + 'arch/powerpc/kernel/syscalls/syscall.tbl'), ['common', '32', 'nospu']),
};
// XNU : « numéro AUE_x ALL { type nom(…) … } » ; les entrées nosys/enosys sont des trous
const xnu = new Map();
for (const l of (await get('https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/syscalls.master')).split('\n')) {
  const m = /^(\d+)\s+AUE_\w+\s+\w+\s+\{\s*[\w ]+?\b(\w+)\s*\(/.exec(l);
  if (m && !/^(?:nosys|enosys)$/.test(m[2])) xnu.set(Number(m[1]), m[2]);
}
tables['macos'] = xnu;
const out = Object.fromEntries(Object.entries(tables).map(([k, m]) => {
  const nums = [...m.keys()], base = Math.min(...nums), max = Math.max(...nums), names = [];
  for (let n = base; n <= max; n++) names.push(m.get(n) ?? '');
  return [k, { base, names: names.join(',') }];
}));
writeFileSync(new URL('../src/native/syscalltab.ts', import.meta.url), `// Généré par scripts/gen-syscalls.mjs (Linux ${tag}, XNU) : ne pas modifier à la main.\n// Numéros et noms des appels système (faits repris des tables du noyau Linux et de XNU ; voir THIRD_PARTY_NOTICES.md).\nexport const SYSCALL_TABLES: Record<string, { base: number; names: string }> = ${JSON.stringify(out, null, 1)};\n`);
console.log(Object.entries(tables).map(([k, m]) => `${k} ${m.size}`).join(' · '));
