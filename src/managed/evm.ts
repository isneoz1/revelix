// Contrats EVM : désassemblage, fonctions et signatures (evmole), pseudo-code par exécution symbolique.
const OPN: Record<number, [string, number, number]> = {};
{
  const s = (at: number, l: string) => l.split(' ').forEach((x, i) => { const [n, p, q] = x.split(':'); if (n !== '-') OPN[at + i] = [n, Number(p), Number(q)]; });
  s(0x00, 'STOP:0:0 ADD:2:1 MUL:2:1 SUB:2:1 DIV:2:1 SDIV:2:1 MOD:2:1 SMOD:2:1 ADDMOD:3:1 MULMOD:3:1 EXP:2:1 SIGNEXTEND:2:1');
  s(0x10, 'LT:2:1 GT:2:1 SLT:2:1 SGT:2:1 EQ:2:1 ISZERO:1:1 AND:2:1 OR:2:1 XOR:2:1 NOT:1:1 BYTE:2:1 SHL:2:1 SHR:2:1 SAR:2:1 CLZ:1:1');
  s(0x20, 'KECCAK256:2:1');
  s(0x30, 'ADDRESS:0:1 BALANCE:1:1 ORIGIN:0:1 CALLER:0:1 CALLVALUE:0:1 CALLDATALOAD:1:1 CALLDATASIZE:0:1 CALLDATACOPY:3:0 CODESIZE:0:1 CODECOPY:3:0 GASPRICE:0:1 EXTCODESIZE:1:1 EXTCODECOPY:4:0 RETURNDATASIZE:0:1 RETURNDATACOPY:3:0 EXTCODEHASH:1:1 BLOCKHASH:1:1 COINBASE:0:1 TIMESTAMP:0:1 NUMBER:0:1 PREVRANDAO:0:1 GASLIMIT:0:1 CHAINID:0:1 SELFBALANCE:0:1 BASEFEE:0:1 BLOBHASH:1:1 BLOBBASEFEE:0:1');
  s(0x50, 'POP:1:0 MLOAD:1:1 MSTORE:2:0 MSTORE8:2:0 SLOAD:1:1 SSTORE:2:0 JUMP:1:0 JUMPI:2:0 PC:0:1 MSIZE:0:1 GAS:0:1 JUMPDEST:0:0 TLOAD:1:1 TSTORE:2:0 MCOPY:3:0 PUSH0:0:1');
  for (let i = 0; i < 32; i++) OPN[0x60 + i] = [`PUSH${i + 1}`, 0, 1];
  for (let i = 0; i < 16; i++) { OPN[0x80 + i] = [`DUP${i + 1}`, i + 1, i + 2]; OPN[0x90 + i] = [`SWAP${i + 1}`, i + 2, i + 2]; }
  s(0xa0, 'LOG0:2:0 LOG1:3:0 LOG2:4:0 LOG3:5:0 LOG4:6:0');
  s(0xf0, 'CREATE:3:1 CALL:7:1 CALLCODE:7:1 RETURN:2:0 DELEGATECALL:6:1 CREATE2:4:1'); OPN[0xfa] = ['STATICCALL', 6, 1]; OPN[0xfd] = ['REVERT', 2, 0]; OPN[0xfe] = ['INVALID', 0, 0]; OPN[0xff] = ['SELFDESTRUCT', 1, 0];
}
export interface EIns { pc: number; op: string; arg?: string; code: number }
/** Octets d'un contrat à partir d'un fichier binaire ou hexadécimal. */
export function evmBytes(b: Buffer): Buffer {
  const t = b.toString('latin1').trim();
  if (/^(0x)?[0-9a-fA-F\s]+$/.test(t) && t.replace(/\s|^0x/g, '').length % 2 === 0) return Buffer.from(t.replace(/^0x/i, '').replace(/\s/g, ''), 'hex');
  if (t.startsWith('{')) { try { const j = JSON.parse(t); const h = j.deployedBytecode?.object ?? j.deployedBytecode ?? j.bytecode?.object ?? j.bytecode ?? j.result; if (typeof h === 'string') return Buffer.from(h.replace(/^0x/, '').replace(/__.{38}/g, '0'.repeat(40)), 'hex'); } catch { /* pas du JSON */ } }
  return b;
}
export function evmDisasm(b: Buffer): EIns[] { const out: EIns[] = []; for (let p = 0; p < b.length;) { const c = b[p], d = OPN[c], pc = p++; const r: EIns = { pc, op: d ? d[0] : `INCONNU_${c.toString(16)}`, code: c }; if (c >= 0x60 && c <= 0x7f) { const n = c - 0x5f; r.arg = '0x' + b.subarray(p, p + n).toString('hex'); p += n; } out.push(r); } return out; }
/** Métadonnées CBOR de fin (compilateur, IPFS). */
export function evmMetadata(b: Buffer): any { if (b.length < 4) return null; const n = b.readUInt16BE(b.length - 2); if (n < 8 || n + 2 > b.length) return null; const c = b.subarray(b.length - 2 - n, b.length - 2); if ((c[0] & 0xe0) !== 0xa0) return null; const t = c.toString('latin1'), r: any = { taille: n }; let i = t.indexOf('solc'); if (i >= 0 && c[i + 4] === 0x43) r.solc = `${c[i + 5]}.${c[i + 6]}.${c[i + 7]}`; else if (i >= 0) { const m = t.slice(i + 4).match(/[\d.]+[-\w.+]*/); if (m) r.solc = m[0]; } i = t.indexOf('ipfs'); if (i >= 0 && c[i + 4] === 0x58) r.ipfs_sha256 = c.subarray(i + 8, i + 40).toString('hex'); i = t.indexOf('bzzr'); if (i >= 0) r.swarm = c.subarray(i + 7, i + 39).toString('hex'); if (t.includes('experimental')) r.experimental = true; return r; }
/** Position du code d'exécution dans un code d'initialisation. */
export function evmRuntime(b: Buffer): { off: number; code: Buffer } | null { for (let p = 0; p + 6 < Math.min(b.length, 4096);) { const c = b[p]; if (c === 0x39) { for (let q = p; q < p + 12; q++) if (b[q] === 0xf3) { for (let k = p + 1; k < Math.min(b.length - 4, p + 40); k++) if (b[k] === 0xfe && (b[k + 1] === 0x60 || b[k + 1] === 0x5f)) return { off: k + 1, code: b.subarray(k + 1) }; } } p += c >= 0x60 && c <= 0x7f ? c - 0x5e : 1; } return null; }

interface S { e: string; n?: bigint }
const M256 = (1n << 256n) - 1n;
const num = (n: bigint): S => ({ e: n < 4096n ? n.toString() : '0x' + n.toString(16), n });
const BIN: Record<string, [string, (a: bigint, b: bigint) => bigint]> = { ADD: ['+', (a, b) => (a + b) & M256], SUB: ['-', (a, b) => (a - b) & M256], MUL: ['*', (a, b) => (a * b) & M256], DIV: ['/', (a, b) => (b ? a / b : 0n)], MOD: ['%', (a, b) => (b ? a % b : 0n)], AND: ['&', (a, b) => a & b], OR: ['|', (a, b) => a | b], XOR: ['^', (a, b) => a ^ b], LT: ['<', (a, b) => (a < b ? 1n : 0n)], GT: ['>', (a, b) => (a > b ? 1n : 0n)], EQ: ['==', (a, b) => (a === b ? 1n : 0n)], EXP: ['**', (a, b) => { let r = 1n; for (let i = 0n; i < b && i < 256n; i++) r = (r * a) & M256; return r; }] };
/** Pseudo-code d'une fonction, par exécution symbolique à partir de son point d'entrée. */
export function evmDecompile(b: Buffer, entry: number, o: { maxBlocks?: number; stack?: string[] } = {}): string {
  const ins = evmDisasm(b), at = new Map(ins.map((x, i) => [x.pc, i])), out: string[] = [], seen = new Map<string, number>();
  let budget = o.maxBlocks ?? 600, nt = 0;
  const par = (x: S) => (/^[\w.\[\]()$]+$/.test(x.e) && !/ /.test(x.e) ? x.e : `(${x.e})`);
  const walk = (pc: number, st: S[], d: number, mem: Map<string, S>): void => {
    const I = '  '.repeat(d);
    for (;;) {
      const key = `${pc}:${st.length}:${st.slice(-3).map((s) => (s.n !== undefined ? s.n : '')).join()}`;
      if (seen.has(key)) { out.push(`${I}goto bloc_${pc.toString(16)};`); return; }
      if (budget-- <= 0 || d > 40) { out.push(`${I}// … limite atteinte à 0x${pc.toString(16)}`); return; }
      seen.set(key, out.length);
      out.push(`${I}// bloc_${pc.toString(16)}`);
      let k = at.get(pc);
      if (k === undefined) { out.push(`${I}// destination invalide 0x${pc.toString(16)}`); return; }
      let next = -1;
      for (; k < ins.length; k++) {
        const i = ins[k], def = OPN[i.code];
        if (k > at.get(pc)! && i.op === 'JUMPDEST') { next = i.pc; break; }
        if (!def) { out.push(`${I}invalide(0x${i.code.toString(16)});`); return; }
        const pop = (): S => st.pop() ?? { e: 'entrée' };
        const push = (s: S) => { if (s.e.length > 160) { const t = `t${nt++}`; out.push(`${I}${t} = ${s.e};`); st.push({ e: t }); } else st.push(s); };
        const op = i.op;
        if (op === 'PUSH0') { push(num(0n)); continue; }
        if (op.startsWith('PUSH')) { push(num(BigInt(i.arg || '0x0'))); continue; }
        if (op.startsWith('DUP')) { const n = Number(op.slice(3)); push({ ...(st[st.length - n] ?? { e: 'entrée' }) }); continue; }
        if (op.startsWith('SWAP')) { const n = Number(op.slice(4)); while (st.length < n + 1) st.unshift({ e: 'entrée' }); const a = st.length - 1, q = a - n; [st[a], st[q]] = [st[q], st[a]]; continue; }
        if (BIN[op]) { const x = pop(), y = pop(); if (x.n !== undefined && y.n !== undefined) push(num(BIN[op][1](x.n, y.n))); else if (op === 'AND' && x.n === (1n << 160n) - 1n) push({ e: `address(${y.e})` }); else if (op === 'AND' && y.n === (1n << 160n) - 1n) push({ e: `address(${x.e})` }); else push({ e: `${par(x)} ${BIN[op][0]} ${par(y)}` }); continue; }
        switch (op) {
          case 'JUMPDEST': continue;
          case 'POP': { const x = pop(); if (/\b(call|create)\b/.test(x.e)) out.push(`${I}${x.e};`); continue; }
          case 'ISZERO': { const x = pop(); push(x.n !== undefined ? num(x.n === 0n ? 1n : 0n) : x.e.startsWith('!') ? { e: x.e.slice(1).replace(/^\((.*)\)$/s, '$1') } : { e: `!${par(x)}` }); continue; }
          case 'NOT': { const x = pop(); push(x.n !== undefined ? num(x.n ^ M256) : { e: `~${par(x)}` }); continue; }
          case 'SHL': case 'SHR': case 'SAR': { const n = pop(), x = pop(); if (n.n !== undefined && x.n !== undefined && op !== 'SAR') push(num(op === 'SHL' ? (n.n > 255n ? 0n : (x.n << n.n) & M256) : n.n > 255n ? 0n : x.n >> n.n)); else if (op === 'SHR' && n.n === 224n && x.e === 'calldata[0]') push({ e: 'msg.sig' }); else push({ e: `${par(x)} ${op === 'SHL' ? '<<' : '>>'} ${par(n)}` }); continue; }
          case 'SLT': case 'SGT': case 'SDIV': case 'SMOD': { const x = pop(), y = pop(); push({ e: `${op.toLowerCase()}(${x.e}, ${y.e})` }); continue; }
          case 'CALLDATALOAD': { const x = pop(); push({ e: x.n !== undefined && x.n >= 4n && (x.n - 4n) % 32n === 0n ? `arg${(x.n - 4n) / 32n}` : `calldata[${x.e}]` }); continue; }
          case 'MLOAD': { const x = pop(); const m = mem.get(x.e); push(m && m.e.length < 100 ? { ...m } : { e: x.n === 0x40n ? 'mem_libre' : `mem[${x.e}]` }); continue; }
          case 'MSTORE': { const x = pop(), y = pop(); mem.set(x.e, y); if (x.n !== 0x40n) out.push(`${I}mem[${x.e}] = ${y.e};`); continue; }
          case 'MSTORE8': { const x = pop(), y = pop(); out.push(`${I}mem8[${x.e}] = ${y.e};`); continue; }
          case 'SLOAD': push({ e: `storage[${pop().e}]` }); continue;
          case 'TLOAD': push({ e: `transient[${pop().e}]` }); continue;
          case 'SSTORE': { const x = pop(), y = pop(); out.push(`${I}storage[${x.e}] = ${y.e};`); continue; }
          case 'TSTORE': { const x = pop(), y = pop(); out.push(`${I}transient[${x.e}] = ${y.e};`); continue; }
          case 'KECCAK256': { const p = pop(), n = pop(); const m0 = mem.get(p.e), m1 = mem.get(num((p.n ?? -1n) + 32n).e); push({ e: n.n === 64n && m0 && m1 ? `keccak(${m0.e}, ${m1.e})` : n.n === 32n && m0 ? `keccak(${m0.e})` : `keccak(mem[${p.e}:+${n.e}])` }); continue; }
          case 'CALLER': push({ e: 'msg.sender' }); continue; case 'CALLVALUE': push({ e: 'msg.value' }); continue; case 'ORIGIN': push({ e: 'tx.origin' }); continue; case 'ADDRESS': push({ e: 'this' }); continue; case 'TIMESTAMP': push({ e: 'block.timestamp' }); continue; case 'NUMBER': push({ e: 'block.number' }); continue; case 'CALLDATASIZE': push({ e: 'msg.data.length' }); continue; case 'GAS': push({ e: 'gasleft()' }); continue; case 'CHAINID': push({ e: 'block.chainid' }); continue; case 'PC': push(num(BigInt(i.pc))); continue;
          case 'CALL': case 'CALLCODE': case 'DELEGATECALL': case 'STATICCALL': { const a = Array.from({ length: def[1] }, pop), v = op === 'CALL' || op === 'CALLCODE', sig = mem.get(a[v ? 3 : 2]?.e ?? ''); const t = `ok${nt++}`; out.push(`${I}${t} = ${op.toLowerCase()}(${a[1].e}${v && a[2].e !== '0' ? `, value: ${a[2].e}` : ''}${sig ? `, données: ${sig.e}` : `, mem[${a[v ? 3 : 2].e}:+${a[v ? 4 : 3].e}]`});`); push({ e: t }); continue; }
          case 'CREATE': case 'CREATE2': { const a = Array.from({ length: def[1] }, pop); const t = `adr${nt++}`; out.push(`${I}${t} = ${op.toLowerCase()}(value: ${a[0].e}, mem[${a[1].e}:+${a[2].e}]${a[3] ? `, sel: ${a[3].e}` : ''});`); push({ e: t }); continue; }
          case 'STOP': out.push(`${I}return;`); return;
          case 'RETURN': { const p = pop(), n = pop(); const m = n.n === 32n ? mem.get(p.e) : undefined; out.push(`${I}return ${m ? m.e : `mem[${p.e}:+${n.e}]`};`); return; }
          case 'REVERT': { const p = pop(), n = pop(); const m = mem.get(p.e); const pan = m?.n === 0x4e487b71n << 224n ? ` panic(${mem.get('4')?.e ?? '?'})` : ''; out.push(`${I}revert${n.n === 0n ? '()' : pan || `(mem[${p.e}:+${n.e}])`};`); return; }
          case 'INVALID': out.push(`${I}assert(false);`); return;
          case 'SELFDESTRUCT': out.push(`${I}selfdestruct(${pop().e});`); return;
          case 'JUMP': { const t = pop(); if (t.n === undefined) { out.push(`${I}goto *(${t.e});`); return; } next = Number(t.n); break; }
          case 'JUMPI': {
            const t = pop(), c = pop();
            if (c.n !== undefined) { if (c.n !== 0n && t.n !== undefined) { next = Number(t.n); break; } continue; }
            if (t.n === undefined) { out.push(`${I}if (${c.e}) goto *(${t.e});`); continue; }
            out.push(`${I}if (${c.e}) {`);
            walk(Number(t.n), st.map((s) => ({ ...s })), d + 1, new Map(mem));
            out.push(`${I}}`);
            continue;
          }
          default: {
            const a = Array.from({ length: def[1] }, pop);
            if (op.startsWith('LOG')) { out.push(`${I}emit log(${a.slice(2).map((x) => x.e).join(', ')}${a.length > 2 ? ', ' : ''}mem[${a[0].e}:+${a[1].e}]);`); continue; }
            const e = `${op.toLowerCase()}(${a.map((x) => x.e).join(', ')})`;
            if (def[2]) push({ e }); else out.push(`${I}${e};`);
            continue;
          }
        }
        break;
      }
      if (next < 0) return;
      pc = next;
    }
  };
  walk(entry, (o.stack ?? []).map((e) => ({ e })), 0, new Map());
  // Étiquettes non référencées retirées
  const refs = new Set(out.flatMap((l) => [...l.matchAll(/goto (bloc_\w+)/g)].map((m) => m[1])));
  return out.filter((l) => { const m = l.trim().match(/^\/\/ (bloc_\w+)$/); return !m || refs.has(m[1]); }).map((l) => l.replace(/\/\/ (bloc_\w+)$/, '$1:')).join('\n');
}
export async function evmInfo(b: Buffer): Promise<any> {
  const m: any = await import('evmole');
  const f = m.contractInfo ?? m.default?.contractInfo;
  return f('0x' + b.toString('hex'), { selectors: true, arguments: true, stateMutability: true, storage: true, proxy: true, metadata: true });
}
/** Fichier ressemblant à du code EVM. */
export function looksEvm(b: Buffer): boolean { const c = evmBytes(b); if (c.length < 20 || c.length > 200_000) return false; const h = c.subarray(0, 5).toString('hex'); return /^(6080604052|6060604052|60a0604052|60c0604052|60e0604052|6040608)/.test(h) || /^(5f3560e01c|60003560e0|3660008037|363d3d373d)/.test(c.subarray(0, 8).toString('hex')); }
