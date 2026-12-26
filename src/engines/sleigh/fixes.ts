// Errors of the published grammars, corrected where they are read: in the instruction decoder and in the grammar given
// to the decompiler engine. The files themselves stay as published.
import { E, OP } from './sla.ts';
import { armFixes, armText, armXml, decoderGrammar, xmlGrammar, type Grammar } from './fixarm.ts';
import { a64Fixes, a64Xml } from './fixa64.ts';
import { ppcFixes, ppcText } from './fixppc.ts';
import { rvFixes, rvText } from './fixriscv.ts';
import { loongFixes, loongText } from './fixloong.ts';
import { mipsFixes } from './fixmips.ts';
import { mipsText } from './mipstext.ts';
import { hppaFixes } from './fixhppa.ts';
import { sh4Fixes } from './fixsh4.ts';
import { sparcFixes } from './fixsparc.ts';
import { sparcText } from './sparctext.ts';
import { csrMaker } from '../../native/hwregs.ts';

/**
 * V850E3 and RH850: the grammar reads the system register in “ldsr” and writes it in “stsr”, the opposite of what the
 * processor does, and takes one register field for the other in “stsr” (encoding: reg2 in bits 11–15, regID in bits 0–4).
 */
const V850E3 = 'V850e3.sla';
/**
 * x86-64: with a 32-bit address, index 4 of the SIB byte means “no index” only when REX.X is 0; with it, it is r12d.
 * The grammar checks this for 64-bit addresses and forgets it for the six forms without index of the 32-bit ones,
 * so that [ebx+r12d*4] was read as [ebx].
 */
const X64 = 'x86-64.sla', NO_INDEX = [7, 9, 11, 13, 15, 17], REX_X = '<context_pat><pat_block offset="2" nonzero="1"><mask_word mask="0x40000000" val="0x0"/></pat_block></context_pat>';
/** 32-bit Arm (Advanced SIMD, floating point): the corrections of fixarm.ts; AArch64: those of fixa64.ts; PowerPC: those of fixppc.ts; RISC-V: those of fixriscv.ts; LoongArch: those of fixloong.ts; MIPS: those of fixmips.ts; PA-RISC: those of fixhppa.ts; SuperH: those of fixsh4.ts; SPARC: those of fixsparc.ts. */
const ARM = /^ARM/, A64 = /^AARCH64/, PPC = /^ppc_/, RV = /^riscv/, LOONG = /^loongarch/, MIPS = /^mips/, HPPA = /^pa-risc/, SH4 = /^SuperH4_/, SPARC = /^SparcV9_/;

/**
 * Version of what fixXml writes: the decompiler engine converts again the grammars it stored with another one. The test
 * of the grammar corrections (tests/emulator.test.ts) computes the digest of every grammar that fixXml changes and checks
 * it against sha1, so that a change of a correction fails until the version is raised and the new digest recorded.
 */
export const FIXES = { version: 15, sha1: 'ee797fb4ca7c14ae6e085f2be1276704a449fc04' };
/** Whether fixXml can change the grammar of this .sla file. */
export const fixable = (sla: string): boolean => ARM.test(sla) || A64.test(sla) || PPC.test(sla) || RV.test(sla) || LOONG.test(sla) || MIPS.test(sla) || HPPA.test(sla) || SH4.test(sla) || sla === X64 || SPARC.test(sla) || sla === V850E3;

/** Correction of the symbols of the instruction decoder (s: the decoder, which keeps the list of what was corrected). */
export function fixSymbols(syms: any[], sla: string, s?: any): void {
  if (ARM.test(sla)) {
    const g = s ? decoderGrammar(syms, s, OP, E) : null;
    if (s) { s.fixes = g ? armFixes(g) : []; armText(syms, s); }
    return;
  }
  if (A64.test(sla)) { const g = s ? decoderGrammar(syms, s, OP, E) : null; if (s) s.fixes = g ? a64Fixes(g) : []; return; }
  // the p-code in both readers; the text in the decoder alone (the decompiler engine does not print instructions)
  if (PPC.test(sla)) { if (s) { const g = decoderGrammar(syms, s, OP, E); s.fixes = [...(g ? ppcFixes(g) : []), ...ppcText(syms, s)]; } return; }
  if (RV.test(sla)) { if (s) { const g = decoderGrammar(syms, s, OP, E); s.fixes = [...(g ? rvFixes(g, s.lang?.sets) : []), ...rvText(syms, csrMaker(s.lang?.id ?? ''))]; } return; }
  if (LOONG.test(sla)) { if (s) { const g = decoderGrammar(syms, s, OP, E); s.fixes = [...(g ? loongFixes(g) : []), ...loongText(syms)]; } return; }
  if (MIPS.test(sla)) { if (s) { const g = decoderGrammar(syms, s, OP, E); s.fixes = [...(g ? mipsFixes(g, s.lang?.sets) : []), ...mipsText(syms, s)]; } return; }
  if (HPPA.test(sla)) { if (s) { const g = decoderGrammar(syms, s, OP, E); s.fixes = g ? hppaFixes(g) : []; } return; }
  if (SH4.test(sla)) { if (s) { const g = decoderGrammar(syms, s, OP, E); s.fixes = g ? sh4Fixes(g) : []; } return; }
  if (SPARC.test(sla)) { if (s) { const g = decoderGrammar(syms, s, OP, E); s.fixes = [...(g ? sparcFixes(g, s.lang?.sets) : []), ...sparcText(syms, s)]; } return; }
  if (sla === X64) {
    const t = syms.find((s) => s?.name === 'addr32' && s.ctors); if (t?.ctors.length !== 18) return;
    const forms = new Set(NO_INDEX.map((k) => t.ctors[k])), walk = (d: any): void => { for (const q of d.list) if (forms.has(q.ct)) { const p = q.p; q.p = { match: (w: any) => !(w.ctx.words[0] >>> 14 & 1) && p.match(w) }; } for (const k of d.kids) walk(k); };
    walk(t.tree); return;
  }
  if (sla !== V850E3) return;
  const named = (n: string, kind: string) => syms.find((s) => s?.name === n && s.kind === kind), table = (n: string) => syms.find((s) => s?.name === n && s.ctors);
  const all: any[] = syms.flatMap((s) => s?.ctors ?? []), ld = all.find((c) => c.pieces[0] === 'ldsr' && c.operands.length === 3), st = all.find((c) => c.pieces[0] === 'stsr' && c.operands.length === 3);
  const a = ld?.tpl?.ops.find((o: any) => o.op === OP.LOAD), b = st?.tpl?.ops.find((o: any) => o.op === OP.STORE), low = named('op0004', 'value'), high = table('R1115');
  if (!a || !b || !low || !high) return;
  Object.assign(a, { op: OP.STORE, in: [...a.in, a.out], out: null }); Object.assign(b, { op: OP.LOAD, out: b.in[2], in: b.in.slice(0, 2) });
  st.operands[0].defexp = low.patval; st.operands[1].triple = high;
}

/** Corrections of the p-code made in the grammar of the decompiler engine, and their list. */
function onXml(xml: string, f: (g: Grammar) => string[]): { xml: string; done: string[] } {
  const r = xmlGrammar(xml); if ('error' in r) return { xml, done: [`error:${r.error}`] };
  let done: string[];
  try { done = f(r.g); } catch (e) { return { xml, done: [`error:${(e as Error).message}`] }; }
  return done.length ? { xml: r.text(), done } : { xml, done };
}
/** Those of PowerPC, and those of RISC-V (sets: the additional instructions of a variant of the language). */
export const ppcXml = (xml: string) => onXml(xml, ppcFixes);
export const rvXml = (xml: string, sets?: string[]) => onXml(xml, (g) => rvFixes(g, sets));
export const loongXml = (xml: string) => onXml(xml, loongFixes);
export const mipsXml = (xml: string, sets?: string[]) => onXml(xml, (g) => mipsFixes(g, sets));
export const hppaXml = (xml: string) => onXml(xml, hppaFixes);
export const sh4Xml = (xml: string) => onXml(xml, sh4Fixes);
export const sparcXml = (xml: string, sets?: string[]) => onXml(xml, (g) => sparcFixes(g, sets));

/** The same correction in the grammar of the decompiler engine. */
export function fixXml(xml: Buffer, sla: string, sets?: string[]): Buffer {
  if (ARM.test(sla)) { const t = xml.toString('utf8'), r = armXml(t); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (A64.test(sla)) { const t = xml.toString('utf8'), r = a64Xml(t); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (PPC.test(sla)) { const t = xml.toString('utf8'), r = ppcXml(t); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (RV.test(sla)) { const t = xml.toString('utf8'), r = rvXml(t, sets); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (LOONG.test(sla)) { const t = xml.toString('utf8'), r = loongXml(t); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (MIPS.test(sla)) { const t = xml.toString('utf8'), r = mipsXml(t, sets); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (HPPA.test(sla)) { const t = xml.toString('utf8'), r = hppaXml(t); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (SH4.test(sla)) { const t = xml.toString('utf8'), r = sh4Xml(t); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (SPARC.test(sla)) { const t = xml.toString('utf8'), r = sparcXml(t, sets); return r.xml === t ? xml : Buffer.from(r.xml, 'utf8'); }
  if (sla === X64) {
    const s = xml.toString('utf8'), at = s.indexOf('<subtable_sym name="addr32"'), a = s.indexOf('<decision', at), b = s.indexOf('</subtable_sym>', at); if (at < 0 || a < 0 || !/numct="18"/.test(s.slice(at, at + 120))) return xml;
    const tree = s.slice(a, b).replace(/<pair id="(\d+)">(<instruct_pat>(?:(?!<\/instruct_pat>).)*<\/instruct_pat>)<\/pair>/g, (all, id: string, p: string) => (NO_INDEX.includes(Number(id)) ? `<pair id="${id}"><combine_pat>${REX_X}${p}</combine_pat></pair>` : all));
    return Buffer.from(s.slice(0, a) + tree + s.slice(b), 'utf8');
  }
  if (sla !== V850E3) return xml;
  let t = xml.toString('utf8'); const V = '(<varnode_tpl>.*?</varnode_tpl>)';
  const ld = /<constructor [^\n]*<print piece="ldsr"\/>[^\n]*/.exec(t)?.[0], st = /<constructor [^\n]*<print piece="stsr"\/>[^\n]*/.exec(t)?.[0];
  const low = /<value_sym name="op0004"[^\n]*?(<tokenfield [^>]*\/>)/.exec(t)?.[1], high = /<subtable_sym name="R1115" id="(0x[0-9a-f]+)"/.exec(t)?.[1], ids = st && [...st.matchAll(/<oper id="(0x[0-9a-f]+)"\/>/g)].map((m) => m[1]);
  if (!ld || !st || !low || !high || ids?.length !== 3) return xml;
  t = t.replace(ld, () => ld.replace(new RegExp(`<op_tpl code="LOAD">${V}${V}${V}</op_tpl>`), '<op_tpl code="STORE"><null/>$2$3$1</op_tpl>')).replace(st, () => st.replace(new RegExp(`<op_tpl code="STORE"><null/>${V}${V}${V}</op_tpl>`), '<op_tpl code="LOAD">$3$1$2</op_tpl>'));
  t = t.replace(new RegExp(`<operand_sym name="[^"]*" id="${ids[0]}"[^\\n]*`), (l) => l.replace(/<tokenfield [^>]*\/>/, low)).replace(new RegExp(`<operand_sym name="[^"]*" id="${ids[1]}"[^\\n]*`), (l) => l.replace(/subsym="0x[0-9a-f]+"/, `subsym="${high}"`));
  return Buffer.from(t, 'utf8');
}
