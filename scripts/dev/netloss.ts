import { readFileSync } from 'node:fs';
const { DotNet } = await import(new URL('../../src/managed/dotnet.ts', import.meta.url).href);
// Tout ce que l'IL appelle, écrit ou cite doit se retrouver dans le C#
for (const f of process.argv.slice(3)) {
  const n = new DotNet(readFileSync(f)); let m = 0, miss = 0, items = 0; const ex: string[] = [];
  for (const t of n.types) for (const q of t.methods) {
    let b: any; try { b = n.body(q); } catch { continue; } if (!b) continue;
    const c = n.csharp(q), lost: string[] = []; m++;
    const seen = new Set<string>();
    for (const i of b.ins) {
      let k = '';
      if (/^(call|callvirt|newobj)$/.test(i.op)) { const inf = n.tokenInfo(i.arg); if (!inf.name || !inf.sig) continue; k = inf.name.replace(/^(get|set|add|remove)_/, '').replace(/^op_.*/, '').replace(/`\d+$/, ''); if (/^(\.ctor|\.cctor|Invoke|Item|Chars|Concat|Address|Get|Set|)$/.test(k)) { if (i.op === 'newobj') k = (inf.owner ?? '').replace(/<.*/, '').split('.').pop()!.replace(/\[.*/, ''); else continue; } }
      else if (i.op === 'stfld' || i.op === 'stsfld') k = n.tokenInfo(i.arg).name ?? '';
      else if (i.op === 'ldstr') k = JSON.stringify(typeof i.arg === 'string' ? i.arg : n.userString(i.arg));
      if (!k || seen.has(k)) continue; seen.add(k); items++;
      if (!c.includes(k)) lost.push(`${i.op} ${k}`);
    }
    if (lost.length) { miss++; if (ex.length < Number(process.argv[2])) ex.push(`${t.full}.${q.name} : ${lost.slice(0, 4).join(' ; ')}`); }
  }
  console.log(f.split(/[\\/]/).pop(), { methodes: m, elements: items, methodes_avec_perte: miss }); console.log(ex.join('\n').slice(0, 2500));
}
