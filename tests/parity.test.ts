// Parité avec l'outil d'origine : chaque outil cité existe, chaque vue ou action citée est acceptée, document à jour.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, reg } from './helpers.ts';
// @ts-expect-error module JavaScript sans types
import { parityRows, parityMarkdown } from '../scripts/parity.mjs';

const rows: any[] = parityRows(readFileSync(join(ROOT, 'docs', 'parite.txt'), 'utf8'));
test('274 outils d’origine (263 de REA 6.10.1, 11 de REA 7.0.0), sans doublon', () => { assert.equal(rows.length, 274); assert.equal(new Set(rows.map((r) => r.name)).size, 274); });
test('chaque correspondance désigne un outil et une vue qui existent', () => {
  const bad: string[] = [];
  for (const r of rows) {
    if (r.kind === '-') { assert.equal(r.to.length, 0); continue; }
    for (const t of r.to) {
      const tool = reg.tools.get(t.tool);
      if (!tool) { bad.push(`${r.name} → ${t.tool}`); continue; }
      for (const [k, v] of Object.entries(t.args)) { const f = tool.input[k]; if (!f) bad.push(`${r.name} → ${t.tool}.${k}`); else if (f.enum && v !== '…' && !f.enum.includes(String(v))) bad.push(`${r.name} → ${t.tool} ${k}=${v}`); }
    }
  }
  assert.deepEqual(bad, []);
});
test('au moins 240 outils repris nativement', () => { const n = rows.filter((r) => r.kind === '=').length; assert.ok(n >= 240, `${n}`); });
test('docs/PARITE.md est à jour', () => { const f = join(ROOT, 'docs', 'PARITE.md'); assert.ok(existsSync(f)); assert.equal(readFileSync(f, 'utf8').replace(/\r\n/g, '\n'), parityMarkdown(rows)); });
