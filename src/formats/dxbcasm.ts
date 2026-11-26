// Désassembleur des nuanceurs Direct3D 10/11 (DXBC, modèles 4.0 à 5.1).

const OPS = 'add and break breakc call callc case continue continuec cut default deriv_rtx deriv_rty discard div dp2 dp3 dp4 else emit emitthencut endif endloop endswitch eq exp frc ftoi ftou ge iadd if ieq ige ilt imad imax imin imul ine ineg ishl ishr itof label ld ld_ms log loop lt mad min max customdata mov movc mul ne nop not or resinfo ret retc round_ne round_ni round_pi round_z rsq sample sample_c sample_c_lz sample_l sample_d sample_b sqrt switch sincos udiv ult uge umul umad umax umin ushr utof xor dcl_resource dcl_constantbuffer dcl_sampler dcl_indexrange dcl_outputtopology dcl_inputprimitive dcl_maxout dcl_input dcl_input_sgv dcl_input_siv dcl_input_ps dcl_input_ps_sgv dcl_input_ps_siv dcl_output dcl_output_sgv dcl_output_siv dcl_temps dcl_indexableTemp dcl_globalFlags reserved lod gather4 samplepos sampleinfo reserved1 hs_decls hs_control_point_phase hs_fork_phase hs_join_phase emit_stream cut_stream emitThenCut_stream fcall bufinfo deriv_rtx_coarse deriv_rtx_fine deriv_rty_coarse deriv_rty_fine gather4_c gather4_po gather4_po_c rcp f32tof16 f16tof32 uaddc usubb countbits firstbit_hi firstbit_lo firstbit_shi ubfe ibfe bfi bfrev swapc dcl_stream dcl_function_body dcl_function_table dcl_interface dcl_input_control_point_count dcl_output_control_point_count dcl_tessellator_domain dcl_tessellator_partitioning dcl_tessellator_output_primitive dcl_hs_max_tessfactor dcl_hs_fork_phase_instance_count dcl_hs_join_phase_instance_count dcl_thread_group dcl_uav_typed dcl_uav_raw dcl_uav_structured dcl_tgsm_raw dcl_tgsm_structured dcl_resource_raw dcl_resource_structured ld_uav_typed store_uav_typed ld_raw store_raw ld_structured store_structured atomic_and atomic_or atomic_xor atomic_cmp_store atomic_iadd atomic_imax atomic_imin atomic_umax atomic_umin imm_atomic_alloc imm_atomic_consume imm_atomic_iadd imm_atomic_and imm_atomic_or imm_atomic_xor imm_atomic_exch imm_atomic_cmp_exch imm_atomic_imax imm_atomic_imin imm_atomic_umax imm_atomic_umin sync dadd dmax dmin dmul deq dge dlt dne dmov dmovc dtof ftod eval_snapped eval_sample_index eval_centroid dcl_gs_instance_count abort debugBreak reserved2 ddiv dfma drcp msad dtoi dtou itod utod gather4_s gather4_c_s gather4_po_s gather4_po_c_s ld_s ld_ms_s ld_uav_typed_s ld_raw_s ld_structured_s sample_l_s sample_c_lz_s sample_cl_s sample_b_cl_s sample_d_cl_s sample_c_cl_s check_access_fully_mapped'.split(' ');
const KIND = 'r v o x l d s t cb icb label vPrim oDepth null rasterizer oMask stream fp ft if fi fo vOutputControlPointID vForkInstanceID vJoinInstanceID vicp vocp vpc vDomain this u g vThreadID vThreadGroupID vThreadIDInGroup vCoverage vThreadIDInGroupFlattened vGSInstanceID oDepthGE oDepthLE vCycleCounter'.split(' ');
const DIM = ['?', 'buffer', 'texture1d', 'texture2d', 'texture2dms', 'texture3d', 'texturecube', 'texture1darray', 'texture2darray', 'texture2dmsarray', 'texturecubearray', 'raw', 'structured'], SIV: Record<number, string> = { 1: 'position', 2: 'clip_distance', 3: 'cull_distance', 4: 'rendertarget_array_index', 5: 'viewport_array_index', 6: 'vertex_id', 7: 'primitive_id', 8: 'instance_id', 9: 'is_front_face', 10: 'sample_index' }, INTERP = ['', 'constant', 'linear', 'linear centroid', 'linear noperspective', 'linear noperspective centroid', 'linear sample', 'linear noperspective sample'], RET = ['?', 'unorm', 'snorm', 'sint', 'uint', 'float', 'mixed', 'double'];
const PROF = ['ps', 'vs', 'gs', 'hs', 'ds', 'cs'], TOPO: Record<number, string> = { 1: 'pointlist', 2: 'linelist', 3: 'linestrip', 4: 'trianglelist', 5: 'trianglestrip' }, PRIM: Record<number, string> = { 1: 'point', 2: 'line', 3: 'triangle', 6: 'lineadj', 7: 'triangleadj' };

/** Assembleur du nuanceur, ou null si le conteneur n'a pas de bloc SHDR/SHEX. */
export function dxbcAsm(b: Buffer): string | null { try { return find(b); } catch (e: any) { if (e instanceof RangeError || e?.code) throw new Error('DXBC tronqué ou abîmé'); throw e; } }
function find(b: Buffer): string | null {
  const n = b.readUInt32LE(28);
  for (let i = 0; i < Math.min(n, 64); i++) { const o = b.readUInt32LE(32 + i * 4), tag = b.toString('latin1', o, o + 4); if (tag === 'SHDR' || tag === 'SHEX') return asm(b.subarray(o + 8, o + 8 + b.readUInt32LE(o + 4))); }
  return null;
}
function asm(b: Buffer): string {
  const W = (i: number) => b.readUInt32LE(i * 4), v = W(0), end = Math.min(W(1), b.length >> 2), out: string[] = [`${PROF[v >>> 16] ?? `type${v >>> 16}`}_${(v >> 4) & 15}_${v & 15}`], sm51 = (v & 0xff) >= 0x51;
  const f32 = (x: number) => { const t = Buffer.alloc(4); t.writeUInt32LE(x >>> 0); const q = t.readFloatLE(0); return Number.isFinite(q) ? (Math.abs(q) > 1e-6 && Math.abs(q) < 1e9) || q === 0 ? Number(q.toPrecision(7)).toFixed(6).replace(/0+$/, '').replace(/\.$/, '.0') : `0x${x.toString(16)}` : `0x${x.toString(16)}`; };
  let p = 0;
  const operand = (): string => {
    const t = W(p++), nc = t & 3, sel = (t >> 2) & 3, kind = (t >> 12) & 255, dim = (t >> 20) & 3;
    let mod = 0, ext = t >>> 31;
    while (ext) { const e = W(p++); if ((e & 63) === 1) mod = (e >> 6) & 255; ext = e >>> 31; }
    let comp = '';
    if (nc === 2) { if (sel === 0) { const m = (t >> 4) & 15; comp = m && m !== 15 ? '.' + [...'xyzw'].filter((_c, k) => m & (1 << k)).join('') : m === 15 ? '.xyzw' : ''; } else if (sel === 1) { let s = ''; for (let k = 0; k < 4; k++) s += 'xyzw'[(t >> (4 + k * 2)) & 3]; comp = `.${s}`; } else comp = `.${'xyzw'[(t >> 4) & 3]}`; }
    let s: string;
    if (kind === 4 || kind === 5) { const cnt = (nc === 2 ? 4 : 1) * (kind === 5 ? 2 : 1), l: string[] = []; if (kind === 5) { for (let k = 0; k + 1 < cnt; k += 2) { l.push(String(b.readDoubleLE(p * 4))); p += 2; } } else for (let k = 0; k < cnt; k++) l.push(f32(W(p++))); return `${kind === 5 ? 'd' : 'l'}(${l.join(', ')})`; }
    const idx: string[] = [];
    for (let k = 0; k < dim; k++) { const rep = (t >> (22 + k * 3)) & 7; if (rep === 0) idx.push(String(W(p++))); else if (rep === 1) { idx.push(String(b.readBigUInt64LE(p * 4))); p += 2; } else if (rep === 2) idx.push(operand()); else if (rep === 3) { const im = W(p++); idx.push(`${operand()} + ${im}`); } else { p += 2; idx.push(operand()); } }
    const nm = KIND[kind] ?? `type${kind}`;
    s = nm + (idx.length ? (/^\d+$/.test(idx[0]) && nm !== 'icb' && !(nm === 'v' && idx.length > 1) ? idx[0] : `[${idx[0]}]`) + idx.slice(1).map((x) => `[${x}]`).join('') : '') + comp;
    return mod === 1 ? `-${s}` : mod === 2 ? `|${s}|` : mod === 3 ? `-|${s}|` : s;
  };
  let ind = 0;
  for (let i = 2; i < end;) {
    const t = W(i), op = t & 0x7ff, name = OPS[op] ?? `op${op}`;
    let len = (t >>> 24) & 127;
    if (op === 53) { const cls = t >>> 11, n = W(i + 1); if (cls === 3) { const l: string[] = []; for (let k = i + 2; k + 3 < i + n; k += 4) l.push(`{ ${[0, 1, 2, 3].map((z) => f32(W(k + z))).join(', ')} }`); out.push(`dcl_immediateConstantBuffer { ${l.join(', ')} }`); } else if (cls === 0) out.push(`// ${b.toString('latin1', (i + 2) * 4, (i + n) * 4).replace(/\0.*$/s, '')}`); i += Math.max(2, n); continue; }
    if (!len) { out.push(`// flux interrompu au mot ${i}`); break; }
    const next = i + len;
    p = i + 1;
    let ext = t >>> 31, off = '';
    while (ext) { const e = W(p++); if ((e & 63) === 1) { const s4 = (x: number) => ((x & 15) ^ 8) - 8; off = `(${s4(e >> 9)},${s4(e >> 13)},${s4(e >> 17)})`; } ext = e >>> 31; }
    if (/^(else|endif|endloop|endswitch|case|default)$/.test(name)) ind = Math.max(0, ind - 1);
    let s = name + off;
    try {
      const rest = (): string[] => { const l: string[] = []; while (p < next) l.push(operand()); return l; };
      if (name === 'dcl_globalFlags') { const F = [[11, 'refactoringAllowed'], [12, 'enableDoublePrecisionFloatOps'], [13, 'forceEarlyDepthStencil'], [14, 'enableRawAndStructuredBuffers'], [15, 'skipOptimization'], [16, 'enableMinimumPrecision']] as const; s += ' ' + F.filter(([k]) => t & (1 << k)).map(([, n]) => n).join(' | '); }
      else if (name === 'dcl_temps') s += ` ${W(p)}`; else if (name === 'dcl_indexableTemp') s += ` x${W(p)}[${W(p + 1)}], ${W(p + 2)}`;
      else if (name === 'dcl_constantbuffer') { s += ` ${operand()}, ${(t >> 11) & 1 ? 'dynamicIndexed' : 'immediateIndexed'}${sm51 ? `, taille ${W(p)}, espace ${W(p + 1)}` : ''}`; }
      else if (name === 'dcl_sampler') s += ` ${operand()}, mode_${['default', 'comparison', 'mono'][(t >> 11) & 15] ?? '?'}`;
      else if (name === 'dcl_resource' || name === 'dcl_uav_typed') { const o = operand(), r = W(p); s += `_${DIM[(t >> 11) & 31] ?? '?'} (${[0, 1, 2, 3].map((k) => RET[(r >> (k * 4)) & 15] ?? '?').join(',')}) ${o}`; }
      else if (/^dcl_(uav|resource|tgsm)_(structured|raw)$/.test(name)) { const o = operand(); s += ` ${o}${name.endsWith('structured') ? `, ${W(p)}` : name.startsWith('dcl_tgsm') ? `, ${W(p)}` : ''}${name === 'dcl_tgsm_structured' ? `, ${W(p + 1)}` : ''}`; }
      else if (/^dcl_input_ps/.test(name)) { const o = operand(); s += ` ${INTERP[(t >> 11) & 15] ?? ''} ${o}${p < next ? `, ${SIV[W(p)] ?? W(p)}` : ''}`; }
      else if (/^dcl_(input|output)_s[gi]v$/.test(name)) { const o = operand(); s += ` ${o}, ${SIV[W(p) & 0xffff] ?? W(p)}`; }
      else if (/^dcl_(input|output)$/.test(name)) s += ` ${operand()}`;
      else if (name === 'dcl_thread_group') s += ` ${W(p)}, ${W(p + 1)}, ${W(p + 2)}`;
      else if (name === 'dcl_outputtopology') s += ` ${TOPO[(t >> 11) & 127] ?? (t >> 11) & 127}`; else if (name === 'dcl_inputprimitive') { const k = (t >> 11) & 63; s += ` ${PRIM[k] ?? (k >= 8 ? `patch_${k - 7}` : k)}`; }
      else if (/^dcl_(maxout|gs_instance_count|hs_fork_phase_instance_count|hs_join_phase_instance_count)$/.test(name)) s += ` ${W(p)}`; else if (name === 'dcl_hs_max_tessfactor') s += ` l(${f32(W(p))})`;
      else if (/control_point_count$/.test(name)) s += ` ${(t >> 11) & 63}`; else if (name === 'dcl_tessellator_domain') s += ` domain_${['?', 'isoline', 'tri', 'quad'][(t >> 11) & 3]}`; else if (name === 'dcl_tessellator_partitioning') s += ` partitioning_${['?', 'integer', 'pow2', 'fractional_odd', 'fractional_even'][(t >> 11) & 7]}`; else if (name === 'dcl_tessellator_output_primitive') s += ` output_${['?', 'point', 'line', 'triangle_cw', 'triangle_ccw'][(t >> 11) & 7]}`;
      else if (name === 'dcl_indexrange') s += ` ${operand()}, ${W(p)}`; else if (name === 'sync') s += `${(t >> 11) & 1 ? '_t' : ''}${(t >> 11) & 2 ? '_g' : ''}${(t >> 11) & 4 ? '_ugroup' : ''}${(t >> 11) & 8 ? '_uglobal' : ''}`;
      else { if ((t >> 13) & 1 && !/^(if|breakc|continuec|retc|discard|callc|dcl)/.test(name)) s += '_sat'; if (/^(if|breakc|continuec|retc|discard|callc)$/.test(name)) s += (t >> 18) & 1 ? '_nz' : '_z'; if (name === 'resinfo' || name === 'sampleinfo') { const k = (t >> 11) & 3; if (k) s += k === 1 ? '_rcpFloat' : '_uint'; } const l = rest(); if (l.length) s += ' ' + l.join(', '); }
    } catch { s += ' // opérandes illisibles'; }
    out.push('  '.repeat(ind) + s);
    if (/^(if|else|loop|switch|case|default)$/.test(name)) ind++;
    i = next;
  }
  return out.join('\n');
}
