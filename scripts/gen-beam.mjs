// Generates engines/types/beam-opcodes.json from the official genop.tab of Erlang/OTP (Apache-2.0).
import { readFileSync, writeFileSync } from 'node:fs';
const out = {};
for (const m of readFileSync(process.argv[2], 'utf8').matchAll(/^(\d+):\s*-?(\w+)\/(\d+)/gm)) out[m[1]] = [m[2], Number(m[3])];
writeFileSync(new URL('../engines/types/beam-opcodes.json', import.meta.url), JSON.stringify(out));
console.log(Object.keys(out).length, 'opcodes');
