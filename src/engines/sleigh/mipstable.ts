// The instructions of the additional sets of MIPS, in a notation of our own (fixmipsext.ts reads it): their encodings are public
// facts (the architecture's modules, the manuals of the makers, the tables of the assemblers).
//
// A line is “operands: name bits, name bits…”. The operands, in the order of the assembler (“-”: none), are written with a role
// (“=” written, “+” read and written, nothing: read), a kind and the lowest bit of the field (then “.” and its width when it is
// not the usual one of the kind, “+n” a constant added, “<n” a shift to the left):
//   g general register    f floating-point register    v MSA register    d MDMX register    a accumulator    c condition code
//   0 register of coprocessor 0 (the number after it: its select)    C number of a register of another coprocessor ($n)    N number of
//   a general register    q MSA control register    W, V register and control register of VU0    u, s number, without and with
//   a sign    b target of a branch    i element [n]    j element [register]    Q element, register or number (MDMX)
//   m21:s7.9 memory: number(base)    m21 memory: (base)    x16:21 memory: index(base)    w21:11:s3.8 memory: number(base,index)
//   L list of general registers (one instruction for each)    M, z last bit and size of ins and ext    "…" the text itself
//   of the vector unit of the PlayStation 2 (VU0): W6* a register with the channels of the instruction (bits 24:21), W16~ with
//   the last letter of the name, W11! with the end of the name, W11:21 with one component (number in bits 22:21), V11++ and
//   --V11 a pointer moved after or before, V11@ a pointer, %Q %I %R %ACC the registers of these names
// name.{bhwd} bits+step: one instruction for each format, its bits further by step each time; !bits: bits fixed inside a field.
// All bits outside the operands are fixed.

/** Standard instructions, by set. */
export const STANDARD: Record<string, string> = {
  cop: `=g16,C11,u0.3: mfc2 48000000, mfhc2 48600000
g16,C11,u0.3: mtc2 48800000, mthc2 48e00000
=g16,u0.16: mfhc2 48600000
g16,u0.16: mthc2 48e00000
=g16,C11: cfc2 48400000
g16,C11: ctc2 48c00000
=g11,N16: rdpgpr 41400000
N11,g16: wrpgpr 41c00000`,
  cop64: `=g16,C11,u0.3: dmfc2 48200000
g16,C11,u0.3: dmtc2 48a00000`,
  copold: `C16,m21:s0.16: ldc2 d8000000, lwc2 c8000000, sdc2 f8000000, swc2 e8000000
u11.5,x16:21: prefx 4c00000f`,
  cop32: `C16,m21:s0.16: ldc3 dc000000, swc3 ec000000, sdc3 fc000000`,
  cop6: `C16,m11:s0.11: ldc2 49c00000, lwc2 49400000, sdc2 49e00000, swc2 49600000`,
  dsp: `=g11,x16:21: lbux 7c00018a, lhx 7c00010a, lwx 7c00000a
+a11,g21,g16: madd 70000000, maddu 70000001, msub 70000004, msubu 70000005, dpaq_sa.l.w 7c000330, dpaq_s.w.ph 7c000130, dpau.h.qbl 7c0000f0, dpau.h.qbr 7c0001f0, dpsq_sa.l.w 7c000370, dpsq_s.w.ph 7c000170, dpsu.h.qbl 7c0002f0, dpsu.h.qbr 7c0003f0, maq_sa.w.phl 7c000430, maq_sa.w.phr 7c0004b0, maq_s.w.phl 7c000530, maq_s.w.phr 7c0005b0, mulsaq_s.w.ph 7c0001b0, dpa.w.ph 7c000030, dps.w.ph 7c000070, mulsa.w.ph 7c0000b0, dpax.w.ph 7c000230, dpsx.w.ph 7c000270, dpaqx_s.w.ph 7c000630, dpaqx_sa.w.ph 7c0006b0, dpsqx_s.w.ph 7c000670, dpsqx_sa.w.ph 7c0006f0
=g11,a21: mfhi 00000010, mflo 00000012
g21,a11: mthi 00000011, mtlo 00000013
=a11,g21,g16: mult 00000018, multu 00000019
=g11,g16: absq_s.ph 7c000252, absq_s.w 7c000452, bitrev 7c0006d2, precequ.ph.qbla 7c000192, precequ.ph.qbl 7c000112, precequ.ph.qbra 7c0001d2, precequ.ph.qbr 7c000152, preceq.w.phl 7c000312, preceq.w.phr 7c000352, preceu.ph.qbla 7c000792, preceu.ph.qbl 7c000712, preceu.ph.qbra 7c0007d2, preceu.ph.qbr 7c000752, replv.ph 7c0002d2, replv.qb 7c0000d2, absq_s.qb 7c000052
=g11,g21,g16: addq.ph 7c000290, addq_s.ph 7c000390, addq_s.w 7c000590, addsc 7c000410, addu.qb 7c000010, addu_s.qb 7c000110, addwc 7c000450, cmpgu.eq.qb 7c000111, cmpgu.le.qb 7c000191, cmpgu.lt.qb 7c000151, modsub 7c000490, muleq_s.w.phl 7c000710, muleq_s.w.phr 7c000750, muleu_s.ph.qbl 7c000190, muleu_s.ph.qbr 7c0001d0, mulq_rs.ph 7c0007d0, packrl.ph 7c000391, pick.ph 7c0002d1, pick.qb 7c0000d1, precrq.ph.w 7c000511, precrq.qb.ph 7c000311, precrq_rs.ph.w 7c000551, precrqu_s.qb.ph 7c0003d1, subq.ph 7c0002d0, subq_s.ph 7c0003d0, subq_s.w 7c0005d0, subu.qb 7c000050, subu_s.qb 7c000150, addu.ph 7c000210, addu_s.ph 7c000310, adduh.qb 7c000018, adduh_r.qb 7c000098, cmpgdu.eq.qb 7c000611, cmpgdu.lt.qb 7c000651, cmpgdu.le.qb 7c000691, mul.ph 7c000318, mul_s.ph 7c000398, mulq_rs.w 7c0005d8, mulq_s.ph 7c000790, mulq_s.w 7c000598, precr.qb.ph 7c000351, subu.ph 7c000250, subu_s.ph 7c000350, subuh.qb 7c000058, subuh_r.qb 7c0000d8, addqh.ph 7c000218, addqh_r.ph 7c000298, addqh.w 7c000418, addqh_r.w 7c000498, subqh.ph 7c000258, subqh_r.ph 7c0002d8, subqh.w 7c000458, subqh_r.w 7c0004d8
b0.16: bposge32 041c0000, bposge32c 04180000
g21,g16: cmp.eq.ph 7c000211, cmp.le.ph 7c000291, cmp.lt.ph 7c000251, cmpu.eq.qb 7c000011, cmpu.le.qb 7c000091, cmpu.lt.qb 7c000051
=g16,a11,u21.5: extpdp 7c0002b8, extp 7c0000b8, extr_rs.w 7c0001b8, extr_r.w 7c000138, extr_s.h 7c0003b8, extr.w 7c000038
=g16,a11,g21: extpdpv 7c0002f8, extpv 7c0000f8, extrv_rs.w 7c0001f8, extrv_r.w 7c000178, extrv_s.h 7c0003f8, extrv.w 7c000078
+g16,g21: insv 7c00000c
g21,+a11: mthlip 7c0007f8
=g11,g21: raddu.w.qb 7c000510
=g11,u16.10: rddsp 7c0004b8
=g11,s16.10: repl.ph 7c000292
=g11,u16.8: repl.qb 7c000092
+a11,s20.6: shilo 7c0006b8
+a11,g21: shilov 7c0006f8
=g11,g16,u21.4: shll.ph 7c000213, shll_s.ph 7c000313, shra.ph 7c000253, shra_r.ph 7c000353, shrl.ph 7c000653
=g11,g16,u21.3: shll.qb 7c000013, shrl.qb 7c000053, shra.qb 7c000113, shra_r.qb 7c000153
=g11,g16,u21.5: shll_s.w 7c000513, shra_r.w 7c000553
=g11,g16,g21: shllv.ph 7c000293, shllv.qb 7c000093, shllv_s.ph 7c000393, shllv_s.w 7c000593, shrav.ph 7c0002d3, shrav_r.ph 7c0003d3, shrav_r.w 7c0005d3, shrlv.qb 7c0000d3, shrav.qb 7c000193, shrav_r.qb 7c0001d3, shrlv.ph 7c0006d3
g21,u11.10: wrdsp 7c0004f8
+g16,g21,u11.5: append 7c000031, precr_sra.ph.w 7c000791, precr_sra_r.ph.w 7c0007d1, prepend 7c000071
+g16,g21,u11.2: balign 7c000431`,
  dsp64: `=g11,x16:21: ldx 7c00020a
=g11,g16: absq_s.pw 7c000456, absq_s.qh 7c000256, preceq.pw.qhla 7c000396, preceq.pw.qhl 7c000316, preceq.pw.qhra 7c0003d6, preceq.pw.qhr 7c000356, preceq.l.pwl 7c000516, preceq.l.pwr 7c000556, precequ.qh.obla 7c000196, precequ.qh.obl 7c000116, precequ.qh.obra 7c0001d6, precequ.qh.obr 7c000156, preceu.qh.obla 7c000796, preceu.qh.obl 7c000716, preceu.qh.obra 7c0007d6, preceu.qh.obr 7c000756, replv.ob 7c0000d6, replv.pw 7c0004d6, replv.qh 7c0002d6, absq_s.ob 7c000056
=g11,g21,g16: addq.pw 7c000494, addq.qh 7c000294, addq_s.pw 7c000594, addq_s.qh 7c000394, addu.ob 7c000014, addu_s.ob 7c000114, cmpgu.eq.ob 7c000115, cmpgu.le.ob 7c000195, cmpgu.lt.ob 7c000155, muleq_s.pw.qhl 7c000714, muleq_s.pw.qhr 7c000754, muleu_s.qh.obl 7c000194, muleu_s.qh.obr 7c0001d4, mulq_rs.qh 7c0007d4, packrl.pw 7c000395, pick.ob 7c0000d5, pick.pw 7c0004d5, pick.qh 7c0002d5, precrq.ob.qh 7c000315, precrq.pw.l 7c000715, precrq.qh.pw 7c000515, precrq_rs.qh.pw 7c000555, precrqu_s.ob.qh 7c0003d5, subq.pw 7c0004d4, subq.qh 7c0002d4, subq_s.pw 7c0005d4, subq_s.qh 7c0003d4, subu.ob 7c000054, subu_s.ob 7c000154, addu.qh 7c000214, addu_s.qh 7c000314, subu.qh 7c000254, subu_s.qh 7c000354, adduh.ob 7c000614, adduh_r.ob 7c000694, subuh.ob 7c000654, subuh_r.ob 7c0006d4, cmpgdu.eq.ob 7c000615, cmpgdu.lt.ob 7c000655, cmpgdu.le.ob 7c000695, precr.ob.qh 7c000355
b0.16: bposge64 041d0000
g21,g16: cmp.eq.pw 7c000415, cmp.eq.qh 7c000215, cmp.le.pw 7c000495, cmp.le.qh 7c000295, cmp.lt.pw 7c000455, cmp.lt.qh 7c000255, cmpu.eq.ob 7c000015, cmpu.le.ob 7c000095, cmpu.lt.ob 7c000055
=g16,a11,u21.5: dextpdp 7c0002bc, dextp 7c0000bc, dextr.l 7c00043c, dextr_r.l 7c00053c, dextr_rs.l 7c0005bc, dextr_rs.w 7c0001bc, dextr_r.w 7c00013c, dextr_s.h 7c0003bc, dextr.w 7c00003c
=g16,a11,g21: dextpdpv 7c0002fc, dextpv 7c0000fc, dextrv.l 7c00047c, dextrv_r.l 7c00057c, dextrv_rs.l 7c0005fc, dextrv_rs.w 7c0001fc, dextrv_r.w 7c00017c, dextrv_s.h 7c0003fc, dextrv.w 7c00007c
+g16,g21: dinsv 7c00000d
+a11,g21,g16: dmadd 7c000674, dmaddu 7c000774, dmsub 7c0006f4, dmsubu 7c0007f4, dpaq_sa.l.pw 7c000334, dpaq_s.w.qh 7c000134, dpau.h.obl 7c0000f4, dpau.h.obr 7c0001f4, dpsq_sa.l.pw 7c000374, dpsq_s.w.qh 7c000174, dpsu.h.obl 7c0002f4, dpsu.h.obr 7c0003f4, maq_sa.w.qhll 7c000434, maq_sa.w.qhlr 7c000474, maq_sa.w.qhrl 7c0004b4, maq_sa.w.qhrr 7c0004f4, maq_s.l.pwl 7c000734, maq_s.l.pwr 7c0007b4, maq_s.w.qhll 7c000534, maq_s.w.qhlr 7c000574, maq_s.w.qhrl 7c0005b4, maq_s.w.qhrr 7c0005f4, mulsaq_s.l.pw 7c0003b4, mulsaq_s.w.qh 7c0001b4, dpa.w.qh 7c000034, dps.w.qh 7c000074
g21,+a11: dmthlip 7c0007fc
+a11,s19.7: dshilo 7c0006bc
+a11,g21: dshilov 7c0006fc
=g11,g21: raddu.l.ob 7c000514
=g11,u16.8: repl.ob 7c000096
=g11,s16.10: repl.pw 7c000496, repl.qh 7c000296
=g11,g16,u21.3: shll.ob 7c000017, shrl.ob 7c000057, shra.ob 7c000117, shra_r.ob 7c000157
=g11,g16,u21.5: shll.pw 7c000417, shll_s.pw 7c000517, shra.pw 7c000457, shra_r.pw 7c000557
=g11,g16,u21.4: shll.qh 7c000217, shll_s.qh 7c000317, shra.qh 7c000257, shra_r.qh 7c000357, shrl.qh 7c000657
=g11,g16,g21: shllv.ob 7c000097, shllv.pw 7c000497, shllv.qh 7c000297, shllv_s.pw 7c000597, shllv_s.qh 7c000397, shrav.pw 7c0004d7, shrav.qh 7c0002d7, shrav_r.pw 7c0005d7, shrav_r.qh 7c0003d7, shrlv.ob 7c0000d7, shrav.ob 7c000197, shrav_r.ob 7c0001d7, shrlv.qh 7c0006d7
+g16,g21,u11.5: precr_sra.qh.pw 7c000795, precr_sra_r.qh.pw 7c0007d5, dappend 7c000035, prependw 7c000075, prependd 7c0000f5
+g16,g21,u11.3: dbalign 7c000435`,
  mt: `-: dmt 41600bc1, dvpe 41600001, emt 41600be1, evpe 41600021
=g16: dmt 41600bc1, dvpe 41600001, emt 41600be1, evpe 41600021
=g11,g21,g16: fork 7c000008
=g11,u16.5,u5.1,u0.3,u4.1: mftr 41000000
g16,u11.5,u5.1,u0.3,u4.1: mttr 41800000
=g11,C16: mftc2 41000024, mfthc2 41000034, cftc2 41000025
g16,C11: mttc2 41800024, mtthc2 41800034, cttc2 41800025
g21: yield 7c000009
=g11,g21: yield 7c000009`,
  mcu: `u12.3,m21:s0.12: aclr 04070000, aset 04078000
-: iret 42000038`,
  virt: `-: hypcall 42000028, tlbgr 42000009, tlbgwi 4200000a, tlbginv 4200000b, tlbginvf 4200000c, tlbgwr 4200000e, tlbgp 42000010
u11.10: hypcall 42000028
=g16,011: mfgc0 40600000
=g16,011,u0.3: mfgc0 40600000
g16,011: mtgc0 40600200
g16,011,u0.3: mtgc0 40600200`,
  virt64: `=g16,011: dmfgc0 40600100
=g16,011,u0.3: dmfgc0 40600100
g16,011: dmtgc0 40600300
g16,011,u0.3: dmtgc0 40600300`,
  xpa: `=g16,011: mfhc0 40400000, mfhgc0 40600400
=g16,011,u0.3: mfhc0 40400000, mfhgc0 40600400
g16,011: mthc0 40c00000, mthgc0 40600600
g16,011,u0.3: mthc0 40c00000, mthgc0 40600600`,
  crc: `+g16,g21,"=": crc32b 7c00000f, crc32h 7c00004f, crc32w 7c00008f, crc32cb 7c00010f, crc32ch 7c00014f, crc32cw 7c00018f`,
  crc64: `+g16,g21,"=": crc32d 7c0000cf, crc32cd 7c0001cf`,
  ginv: `-: tlbinv 42000003, tlbinvf 42000004
g21: ginvi 7c00003d
g21,u8.2: ginvt 7c0000bd`,
  eva: `=g16,m21:s7.9: lbue 7c000028, lhue 7c000029, lbe 7c00002c, lhe 7c00002d, lle 7c00002e, lwe 7c00002f, lwle 7c000019, lwre 7c00001a
=g16,=g11,g21: llwpe 7c00006e
g16,m21:s7.9: sbe 7c00001c, she 7c00001d, swe 7c00001f, swle 7c000021, swre 7c000022
+g16,m21:s7.9: sce 7c00001e
+g16,g11,g21: scwpe 7c00005e
u16.5,m21:s7.9: cachee 7c00001b, prefe 7c000023`,
  mips3d: `=f6,f11,f16: addr.ps 46c00018, mulr.ps 46c0001a, recip2.d 4620001c, recip2.ps 46c0001c, recip2.s 4600001c, rsqrt2.d 4620001f, rsqrt2.ps 46c0001f, rsqrt2.s 4600001f
c18,b0.16: bc1any2f 45200000, bc1any2t 45210000, bc1any4f 45400000, bc1any4t 45410000
c8,f11,f16: cabs.eq.d 46200072, cabs.eq.ps 46c00072, cabs.eq.s 46000072, cabs.f.d 46200070, cabs.f.ps 46c00070, cabs.f.s 46000070, cabs.le.d 4620007e, cabs.le.ps 46c0007e, cabs.le.s 4600007e, cabs.lt.d 4620007c, cabs.lt.ps 46c0007c, cabs.lt.s 4600007c, cabs.nge.d 4620007d, cabs.nge.ps 46c0007d, cabs.nge.s 4600007d, cabs.ngl.d 4620007b, cabs.ngl.ps 46c0007b, cabs.ngl.s 4600007b, cabs.ngle.d 46200079, cabs.ngle.ps 46c00079, cabs.ngle.s 46000079, cabs.ngt.d 4620007f, cabs.ngt.ps 46c0007f, cabs.ngt.s 4600007f, cabs.ole.d 46200076, cabs.ole.ps 46c00076, cabs.ole.s 46000076, cabs.olt.d 46200074, cabs.olt.ps 46c00074, cabs.olt.s 46000074, cabs.seq.d 4620007a, cabs.seq.ps 46c0007a, cabs.seq.s 4600007a, cabs.sf.d 46200078, cabs.sf.ps 46c00078, cabs.sf.s 46000078, cabs.ueq.d 46200073, cabs.ueq.ps 46c00073, cabs.ueq.s 46000073, cabs.ule.d 46200077, cabs.ule.ps 46c00077, cabs.ule.s 46000077, cabs.ult.d 46200075, cabs.ult.ps 46c00075, cabs.ult.s 46000075, cabs.un.d 46200071, cabs.un.ps 46c00071, cabs.un.s 46000071
=f6,f11: cvt.ps.pw 46800026, cvt.pw.ps 46c00024, recip1.d 4620001d, recip1.ps 46c0001d, recip1.s 4600001d, rsqrt1.d 4620001e, rsqrt1.ps 46c0001e, rsqrt1.s 4600001e`,
  smart: `=g11,x16:21: lwxs 70000088
g21,g16: maddp 70000441, multp 00000459, pperm 70000481
=g11: mflhxu 00000052
g21: mtlhx 00000053`,
  msa: `=v6,v11,v16: sll.{bhwd} 7800000d+200000, sra.{bhwd} 7880000d+200000, srl.{bhwd} 7900000d+200000, bclr.{bhwd} 7980000d+200000, bset.{bhwd} 7a00000d+200000, bneg.{bhwd} 7a80000d+200000, addv.{bhwd} 7800000e+200000, subv.{bhwd} 7880000e+200000, max_s.{bhwd} 7900000e+200000, max_u.{bhwd} 7980000e+200000, min_s.{bhwd} 7a00000e+200000, min_u.{bhwd} 7a80000e+200000, max_a.{bhwd} 7b00000e+200000, min_a.{bhwd} 7b80000e+200000, ceq.{bhwd} 7800000f+200000, clt_s.{bhwd} 7900000f+200000, clt_u.{bhwd} 7980000f+200000, cle_s.{bhwd} 7a00000f+200000, cle_u.{bhwd} 7a80000f+200000, add_a.{bhwd} 78000010+200000, adds_a.{bhwd} 78800010+200000, adds_s.{bhwd} 79000010+200000, adds_u.{bhwd} 79800010+200000, ave_s.{bhwd} 7a000010+200000, ave_u.{bhwd} 7a800010+200000, aver_s.{bhwd} 7b000010+200000, aver_u.{bhwd} 7b800010+200000, subs_s.{bhwd} 78000011+200000, subs_u.{bhwd} 78800011+200000, subsus_u.{bhwd} 79000011+200000, subsuu_s.{bhwd} 79800011+200000, asub_s.{bhwd} 7a000011+200000, asub_u.{bhwd} 7a800011+200000, mulv.{bhwd} 78000012+200000, div_s.{bhwd} 7a000012+200000, div_u.{bhwd} 7a800012+200000, mod_s.{bhwd} 7b000012+200000, mod_u.{bhwd} 7b800012+200000, dotp_s.{hwd} 78200013+200000, dotp_u.{hwd} 78a00013+200000, pckev.{bhwd} 79000014+200000, pckod.{bhwd} 79800014+200000, ilvl.{bhwd} 7a000014+200000, ilvr.{bhwd} 7a800014+200000, ilvev.{bhwd} 7b000014+200000, ilvod.{bhwd} 7b800014+200000, srar.{bhwd} 78800015+200000, srlr.{bhwd} 79000015+200000, hadd_s.{hwd} 7a200015+200000, hadd_u.{hwd} 7aa00015+200000, hsub_s.{hwd} 7b200015+200000, hsub_u.{hwd} 7ba00015+200000, and.v 7800001e, or.v 7820001e, nor.v 7840001e, xor.v 7860001e, fcaf.{wd} 7800001a+200000, fcun.{wd} 7840001a+200000, fceq.{wd} 7880001a+200000, fcueq.{wd} 78c0001a+200000, fclt.{wd} 7900001a+200000, fcult.{wd} 7940001a+200000, fcle.{wd} 7980001a+200000, fcule.{wd} 79c0001a+200000, fsaf.{wd} 7a00001a+200000, fsun.{wd} 7a40001a+200000, fseq.{wd} 7a80001a+200000, fsueq.{wd} 7ac0001a+200000, fslt.{wd} 7b00001a+200000, fsult.{wd} 7b40001a+200000, fsle.{wd} 7b80001a+200000, fsule.{wd} 7bc0001a+200000, fadd.{wd} 7800001b+200000, fsub.{wd} 7840001b+200000, fmul.{wd} 7880001b+200000, fdiv.{wd} 78c0001b+200000, fexp2.{wd} 79c0001b+200000, fexdo.{hw} 7a00001b+200000, ftq.{hw} 7a80001b+200000, fmin.{wd} 7b00001b+200000, fmin_a.{wd} 7b40001b+200000, fmax.{wd} 7b80001b+200000, fmax_a.{wd} 7bc0001b+200000, fcor.{wd} 7840001c+200000, fcune.{wd} 7880001c+200000, fcne.{wd} 78c0001c+200000, mul_q.{hw} 7900001c+200000, fsor.{wd} 7a40001c+200000, fsune.{wd} 7a80001c+200000, fsne.{wd} 7ac0001c+200000, mulr_q.{hw} 7b00001c+200000
=v6,v11,u16.3: slli.b 78700009, srai.b 78f00009, srli.b 79700009, bclri.b 79f00009, bseti.b 7a700009, bnegi.b 7af00009, sat_s.b 7870000a, sat_u.b 78f0000a, srari.b 7970000a, srlri.b 79f0000a
=v6,v11,u16.4: slli.h 78600009, srai.h 78e00009, srli.h 79600009, bclri.h 79e00009, bseti.h 7a600009, bnegi.h 7ae00009, sat_s.h 7860000a, sat_u.h 78e0000a, srari.h 7960000a, srlri.h 79e0000a
=v6,v11,u16.5: slli.w 78400009, srai.w 78c00009, srli.w 79400009, bclri.w 79c00009, bseti.w 7a400009, bnegi.w 7ac00009, addvi.{bhwd} 78000006+200000, subvi.{bhwd} 78800006+200000, maxi_u.{bhwd} 79800006+200000, mini_u.{bhwd} 7a800006+200000, clti_u.{bhwd} 79800007+200000, clei_u.{bhwd} 7a800007+200000, sat_s.w 7840000a, sat_u.w 78c0000a, srari.w 7940000a, srlri.w 79c0000a
=v6,v11,u16.6: slli.d 78000009, srai.d 78800009, srli.d 79000009, bclri.d 79800009, bseti.d 7a000009, bnegi.d 7a800009, sat_s.d 7800000a, sat_u.d 7880000a, srari.d 7900000a, srlri.d 7980000a
+v6,v11,v16: binsl.{bhwd} 7b00000d+200000, binsr.{bhwd} 7b80000d+200000, maddv.{bhwd} 78800012+200000, msubv.{bhwd} 79000012+200000, dpadd_s.{hwd} 79200013+200000, dpadd_u.{hwd} 79a00013+200000, dpsub_s.{hwd} 7a200013+200000, dpsub_u.{hwd} 7aa00013+200000, vshf.{bhwd} 78000015+200000, bmnz.v 7880001e, bmz.v 78a0001e, bsel.v 78c0001e, fmadd.{wd} 7900001b+200000, fmsub.{wd} 7940001b+200000, madd_q.{hw} 7940001c+200000, msub_q.{hw} 7980001c+200000, maddr_q.{hw} 7b40001c+200000, msubr_q.{hw} 7b80001c+200000
+v6,v11,u16.3: binsli.b 7b700009, binsri.b 7bf00009
+v6,v11,u16.4: binsli.h 7b600009, binsri.h 7be00009
+v6,v11,u16.5: binsli.w 7b400009, binsri.w 7bc00009
+v6,v11,u16.6: binsli.d 7b000009, binsri.d 7b800009
=v6,v11,s16.5: maxi_s.{bhwd} 79000006+200000, mini_s.{bhwd} 7a000006+200000, ceqi.{bhwd} 78000007+200000, clti_s.{bhwd} 79000007+200000, clei_s.{bhwd} 7a000007+200000
=v6,m11:s16.10: ld.b 78000020
=v6,m11:s16.10<1: ld.h 78000021
=v6,m11:s16.10<2: ld.w 78000022
=v6,m11:s16.10<3: ld.d 78000023
v6,m11:s16.10: st.b 78000024
v6,m11:s16.10<1: st.h 78000025
v6,m11:s16.10<2: st.w 78000026
v6,m11:s16.10<3: st.d 78000027
+v6,v11,j16: sld.{bhwd} 78000014+200000
+v6,v11,i16.4: sldi.b 78000019
+v6,v11,i16.3: sldi.h 78200019
+v6,v11,i16.2: sldi.w 78300019
+v6,v11,i16.1: sldi.d 78380019
=v6,v11,j16: splat.{bhwd} 78800014+200000
=v6,v11,i16.4: splati.b 78400019
=v6,v11,i16.3: splati.h 78600019
=v6,v11,i16.2: splati.w 78700019
=v6,v11,i16.1: splati.d 78780019
=v6,v11,u16.8: andi.b 78000000, ori.b 79000000, nori.b 7a000000, xori.b 7b000000, shf.{bhw} 78000002+1000000
+v6,v11,u16.8: bmnzi.b 78000001, bmzi.b 79000001, bseli.b 7a000001
v16,b0.16: bnz.v 45e00000, bz.v 45600000, bnz.{bhwd} 47800000+200000, bz.{bhwd} 47000000+200000
=v6,g11: fill.{bhw} 7b00001e+10000
=v6,v11: pcnt.{bhwd} 7b04001e+10000, nloc.{bhwd} 7b08001e+10000, nlzc.{bhwd} 7b0c001e+10000, fclass.{wd} 7b20001e+10000, ftrunc_s.{wd} 7b22001e+10000, ftrunc_u.{wd} 7b24001e+10000, fsqrt.{wd} 7b26001e+10000, frsqrt.{wd} 7b28001e+10000, frcp.{wd} 7b2a001e+10000, frint.{wd} 7b2c001e+10000, flog2.{wd} 7b2e001e+10000, fexupl.{wd} 7b30001e+10000, fexupr.{wd} 7b32001e+10000, ffql.{wd} 7b34001e+10000, ffqr.{wd} 7b36001e+10000, ftint_s.{wd} 7b38001e+10000, ftint_u.{wd} 7b3a001e+10000, ffint_s.{wd} 7b3c001e+10000, ffint_u.{wd} 7b3e001e+10000, move.v 78be0019
=g6,v11,i16.4: copy_s.b 78800019, copy_u.b 78c00019
=g6,v11,i16.3: copy_s.h 78a00019, copy_u.h 78e00019
=g6,v11,i16.2: copy_s.w 78b00019
+v6,i16.4,g11: insert.b 79000019
+v6,i16.3,g11: insert.h 79200019
+v6,i16.2,g11: insert.w 79300019
+v6,i16.4,v11,"[0]": insve.b 79400019
+v6,i16.3,v11,"[0]": insve.h 79600019
+v6,i16.2,v11,"[0]": insve.w 79700019
+v6,i16.1,v11,"[0]": insve.d 79780019
=v6,s11.10: ldi.{bhwd} 7b000007+200000
q6,g11: ctcmsa 783e0019
=g6,q11: cfcmsa 787e0019
=g11,g21,g16,u6.2+1: lsa 00000005`,
  msa64: `=v6,g11: fill.d 7b03001e
=g6,v11,i16.1: copy_s.d 78b80019
=g6,v11,i16.2: copy_u.w 78f00019
+v6,i16.1,g11: insert.d 79380019
=g11,g21,g16,u6.2+1: dlsa 00000015`,
  r6: `u16.5,m21:s7.9: pref 7c000035, cache 7c000025
-: dvp 41600024, evp 41600004, sdbbp 0000000e
=g16: dvp 41600024, evp 41600004
=g16,m21:s7.9: ll 7c000036, lld 7c000037
=g16,=g11,g21: lldp 7c000077, llwp 7c000076
+g16,m21:s7.9: sc 7c000026, scd 7c000027
+g16,g11,g21: scdp 7c000067, scwp 7c000066
u6.20: sdbbp 0000000e
u0.16: sigrie 04170000
=g11,g21,g16,u6.2+1: lsa 00000005, dlsa 00000015
=g11,g21,g16,u6.2: align 7c000220
=g11,g21,g16,u6.3: dalign 7c000224`,
  mdmx: `=d6,d11,Q16.10: add.ob 7800000b!00200000, add.qh 7820000b!00200000, and.ob 7800000c!00200000, and.qh 7820000c!00200000, max.ob 78000007!00200000, max.qh 78200007!00200000, min.ob 78000006!00200000, min.qh 78200006!00200000, msgn.qh 78200000!00200000, mul.ob 78000030!00200000, mul.qh 78200030!00200000, nor.ob 7800000f!00200000, nor.qh 7820000f!00200000, or.ob 7800000e!00200000, or.qh 7820000e!00200000, pickf.ob 78000002!00200000, pickf.qh 78200002!00200000, pickt.ob 78000003!00200000, pickt.qh 78200003!00200000, sll.ob 78000010!00200000, sll.qh 78200010!00200000, sra.qh 78200013!00200000, srl.ob 78000012!00200000, srl.qh 78200012!00200000, sub.ob 7800000a!00200000, sub.qh 7820000a!00200000, xor.ob 7800000d!00200000, xor.qh 7820000d!00200000, pabsdiff.ob 78000009!00200000, pavg.ob 78000008!00200000
d11,Q16.10: adda.ob 78000037!00200000, adda.qh 78200037!00200000, addl.ob 78000437!00200000, addl.qh 78200437!00200000, c.eq.ob 78000001!00200000, c.eq.qh 78200001!00200000, c.lt.ob 78000004!00200000, c.lt.qh 78200004!00200000, c.le.ob 78000005!00200000, c.le.qh 78200005!00200000, mula.ob 78000033!00200000, mula.qh 78200033!00200000, mull.ob 78000433!00200000, mull.qh 78200433!00200000, muls.ob 78000032!00200000, muls.qh 78200032!00200000, mulsl.ob 78000432!00200000, mulsl.qh 78200432!00200000, suba.ob 78000036!00200000, suba.qh 78200036!00200000, subl.ob 78000436!00200000, subl.qh 78200436!00200000, pabsdiffc.ob 78000035!00200000
=d6,d11,d16,u21.3: alni.ob 78000018, alni.qh 7800001a
=d6,d11,d16,g21: alnv.ob 78000019, alnv.qh 7800001b
=f6,f11,c18: movf.l 46a00011, movt.l 46a10011
=d6,d11,c18: movf.l 46a00011, movt.l 46a10011
=f6,f11,g16: movn.l 46a00013, movz.l 46a00012
=d6,d11,g16: movn.l 46a00013, movz.l 46a00012
=d6: rach.ob 7a00003f, rach.qh 7a20003f, racl.ob 7800003f, racl.qh 7820003f, racm.ob 7900003f, racm.qh 7920003f
=d6,Q16.10: rnas.qh 78200025!00200000, rnau.ob 78000021!00200000, rnau.qh 78200021!00200000, rnes.qh 78200026!00200000, rneu.ob 78000022!00200000, rneu.qh 78200022!00200000, rzs.qh 78200024!00200000, rzu.ob 78000020!00200000, rzu.qh 78200020!00200000
=d6,d11,d16: shfl.bfla.qh 7a20001f, shfl.mixh.ob 7980001f, shfl.mixh.qh 7820001f, shfl.mixl.ob 79c0001f, shfl.mixl.qh 78a0001f, shfl.pach.ob 7900001f, shfl.pach.qh 7920001f, shfl.repa.qh 7b20001f, shfl.repb.qh 7ba0001f, shfl.upsl.ob 78c0001f
d11: wach.ob 7a00003e, wach.qh 7a20003e
d11,d16: wacl.ob 7800003e, wacl.qh 7820003e`,
  octeon: `=g11,g21,g16: baddu 70000028, dmul 70000003, seq 7000002a, sne 7000002b, v3mulu 70000011, vmm0 70000010, vmulu 7000000f
g21,u16.5,b0.16: bbit0 c8000000, bbit1 e8000000
g21,u16.5,b0.16: bbit032 d8000000, bbit132 f8000000
=g16,g21,u6.5,u11.5: cins 70000032, exts 7000003a
=g16,g21,u6.5,u11.5: cins32 70000033, exts32 7000003b
=g11,g21: dpop 7000002d, pop 7000002c
=g11,m21,g16: laa 7000049f, laad 700004df, law 7000059f, lawd 700005df
=g11,m21: lac 7000039f, lacd 700003df, lad 7000019f, ladd 700001df, lai 7000009f, laid 700000df, las 7000029f, lasd 700002df
=g11,x16:21: lbx 7c00058a, lbux 7c00018a, ldx 7c00020a, lhx 7c00010a, lhux 7c00050a, lwx 7c00000a, lwux 7c00040a
g21: mtm0 70000008, mtm1 7000000c, mtm2 7000000d, mtp0 70000009, mtp1 7000000a, mtp2 7000000b
g21,g16: mtm0 70000008, mtm1 7000000c, mtm2 7000000d, mtp0 70000009, mtp1 7000000a, mtp2 7000000b, qmac.00 70000412, qmac.01 70000452, qmac.02 70000492, qmac.03 700004d2, qmacs.00 70000012, qmacs.01 70000052, qmacs.02 70000092, qmacs.03 700000d2
g16,m21: saa 70000018, saad 70000019
=g16,g21,s6.10: seqi 7000002e, snei 7000002f
m21: zcb 7000071f, zcbt 7000075f
=g16,u0.16: dmfc2 48200000
g16,u0.16: dmtc2 48a00000`,
  r5900: `f11,f16: adda.s 46000018, c.lt.s 46000034, c.le.s 46000036, madda.s 4600001e, msuba.s 4600001f, mula.s 4600001a, suba.s 46000019
-: di 42000039, ei 42000038, sync 0000000f
"zero",g21,g16: div1 7000001a, divu1 7000001b
"zero",g16: div1 7000001a, divu1 7000001b
=g16,m21:s0.16: lq 78000000
W16,m21:s0.16: lqc2 d8000000, sqc2 f8000000
=f6,f11,f16: madd.s 4600001c, max.s 46000028, min.s 46000029, msub.s 4600001d, rsqrt.s 46000016
g21,g16: madd1 70000020, maddu1 70000021, mult1 70000018, multu1 70000019, pdivbw 70000749, pdivuw 70000369, pdivw 70000349, madd 70000000, maddu 70000001
=g11,g21,g16: madd1 70000020, maddu1 70000021, movn 0000000b, movz 0000000a, mult1 70000018, multu1 70000019, paddsw 70000408, paddub 70000628, padduh 70000528, padduw 70000428, padsbh 70000128, pand 70000489, pceqb 700002a8, pceqh 700001a8, pceqw 700000a8, pcgtb 70000288, pcgth 70000188, pcgtw 70000088, pcpyld 70000389, pcpyud 700003a9, pextlb 70000688, pextlh 70000588, pextlw 70000488, pextub 700006a8, pextuh 700005a8, pextuw 700004a8, phmadh 70000449, phmsbh 70000549, pinteh 700002a9, pinth 70000289, pmaddh 70000409, pmadduw 70000029, pmaddw 70000009, pmaxh 700001c8, pmaxw 700000c8, pminh 700001e8, pminw 700000e8, pmsubh 70000509, pmsubw 70000109, pmulth 70000709, pmultuw 70000329, pmultw 70000309, pnor 700004e9, por 700004a9, ppacb 700006c8, ppach 700005c8, ppacw 700004c8, psubsw 70000448, psubub 70000668, psubuh 70000568, psubuw 70000468, pxor 700004c9, qfsrv 700006e8, paddb 70000208, paddh 70000108, paddw 70000008, paddsb 70000608, paddsh 70000508, psubb 70000248, psubh 70000148, psubw 70000048, psubsb 70000648, psubsh 70000548, madd 70000000, maddu 70000001, mult 00000018, multu 00000019
=g16: mfbpc 4000c000, mfdab 4000c004, mfdabm 4000c005, mfdvb 4000c006, mfdvbm 4000c007, mfiab 4000c002, mfiabm 4000c003
=g16,u1.5: mfps 4000c800, mfpc 4000c801
=g11: mfhi1 70000010, mflo1 70000012, mfsa 00000028, pmfhi 70000209, pmfhl.lh 700000f0, pmfhl.lw 70000030, pmfhl.sh 70000130, pmfhl.slw 700000b0, pmfhl.uw 70000070, pmflo 70000249
g16: mtbpc 4080c000, mtdab 4080c004, mtdabm 4080c005, mtdvb 4080c006, mtdvbm 4080c007, mtiab 4080c002, mtiabm 4080c003
g16,u1.5: mtps 4080c800, mtpc 4080c801
g21: mthi1 70000011, mtlo1 70000013, mtsa 00000029, pmthi 70000229, pmthl.lw 70000031, pmtlo 70000269
g21,s0.16: mtsab 04180000, mtsah 04190000
=g11,g16: pabsh 70000168, pabsw 70000068, pcpyh 700006e9, pexch 700006a9, pexcw 700007a9, pexeh 70000689, pexew 70000789, pext5 70000788, ppac5 700007c8, prevh 700006c9, prot3w 700007c9
=g11,g21: plzcw 70000004
=g11,g16,g21: psllvw 70000089, psravw 700000e9, psrlvw 700000c9
g16,m21:s0.16: sq 7c000000
=f6,f11: trunc.w.s 46000024
=g11,g16,u6.5: psllh 70000034, psllw 7000003c, psrah 70000037, psraw 7000003f, psrlh 70000036, psrlw 7000003e
=g16,V11: cfc2 48400000, cfc2.i 48400001, cfc2.ni 48400000
g16,V11: ctc2 48c00000, ctc2.i 48c00001, ctc2.ni 48c00000
=g16,W11: qmfc2 48200000, qmfc2.i 48200001, qmfc2.ni 48200000
g16,W11: qmtc2 48a00000, qmtc2.i 48a00001, qmtc2.ni 48a00000
u16.5,m21:s0.16: pref cc000000`,
  vu0: `+W16*,W11*: vabs 4a0001fd, vftoi0 4a00017c, vftoi4 4a00017d, vftoi12 4a00017e, vftoi15 4a00017f, vitof0 4a00013c, vitof4 4a00013d, vitof12 4a00013e, vitof15 4a00013f, vmove 4a00033c, vmr32 4a00033d
+W6*,W11*,W16*: vadd 4a000028, vmadd 4a000029, vmax 4a00002b, vmini 4a00002f, vmsub 4a00002d, vmul 4a00002a, vsub 4a00002c
+W6*,W11*,%I: vaddi 4a000022, vmaddi 4a000023, vmaxi 4a00001d, vminii 4a00001f, vmsubi 4a000027, vmuli 4a00001e, vsubi 4a000026
+W6*,W11*,%Q: vaddq 4a000020, vmaddq 4a000021, vmsubq 4a000025, vmulq 4a00001c, vsubq 4a000024
+W6*,W11*,W16~: vaddw 4a000003, vaddx 4a000000, vaddy 4a000001, vaddz 4a000002, vmaddw 4a00000b, vmaddx 4a000008, vmaddy 4a000009, vmaddz 4a00000a, vmaxw 4a000013, vmaxx 4a000010, vmaxy 4a000011, vmaxz 4a000012, vminiw 4a000017, vminix 4a000014, vminiy 4a000015, vminiz 4a000016, vmsubw 4a00000f, vmsubx 4a00000c, vmsuby 4a00000d, vmsubz 4a00000e, vmulw 4a00001b, vmulx 4a000018, vmuly 4a000019, vmulz 4a00001a, vsubw 4a000007, vsubx 4a000004, vsuby 4a000005, vsubz 4a000006
+%ACC*,W16*,W11*: vadda 4a0002bc, vmsuba 4a0002fd
+%ACC*,W11*,%I: vaddai 4a00023e, vmaddai 4a00023f, vmsubai 4a00027f, vmulai 4a0001fe, vsubai 4a00027e
+%ACC*,W11*,%Q: vaddaq 4a00023c, vmaddaq 4a00023d, vmsubaq 4a00027d, vmulaq 4a0001fc, vsubaq 4a00027c
+%ACC*,W11*,W16~: vaddaw 4a00003f, vaddax 4a00003c, vadday 4a00003d, vaddaz 4a00003e, vmaddaw 4a0000bf, vmaddax 4a0000bc, vmadday 4a0000bd, vmaddaz 4a0000be, vmsubaw 4a0000ff, vmsubax 4a0000fc, vmsubay 4a0000fd, vmsubaz 4a0000fe, vmulaw 4a0001bf, vmulax 4a0001bc, vmulay 4a0001bd, vmulaz 4a0001be, vsubaw 4a00007f, vsubax 4a00007c, vsubay 4a00007d, vsubaz 4a00007e
u6.15<3: vcallms 4a000038
V11: vcallmsr 4a000039
W11!,W16~: vclipw.xyz 4bc001ff
=%Q,W11:21,W16:23: vdiv 4a0003bc, vrsqrt 4a0003be
=V6,V11,V16: viadd 4a000030, viand 4a000034, vior 4a000035, visub 4a000031
=V16,V11,s6.5: viaddi 4a000032
=V16,V11@: vilwr.w 4a2003fe, vilwr.x 4b0003fe, vilwr.y 4a8003fe, vilwr.z 4a4003fe
V16,V11@: viswr.w 4a2003ff, viswr.x 4b0003ff, viswr.y 4a8003ff, viswr.z 4a4003ff
+W16*,--V11: vlqd 4a00037e
+W16*,V11++: vlqi 4a00037c
+%ACC*,W11*,W16*: vmadda 4a0002bd, vmula 4a0002be, vsuba 4a0002fc
+W16*,V11: vmfir 4a0003fd
=V16,W11:21: vmtir 4a0003fc
-: vnop 4a0002ff, vwaitq 4a0003bf
+%ACC!,W11!,W16!: vopmula.xyz 4bc002fe
+W6!,W11!,W16!: vopmsub.xyz 4bc0002e
+W16*,%R: vrget 4a00043d, vrnext 4a00043c
+%R,W11:21: vrinit 4a00043e, vrxor 4a00043f
W11*,--V16: vsqd 4a00037f
W11*,V16++: vsqi 4a00037d
=%Q,W16:23: vsqrt 4a2003bd`,
  allegrex: `u16.5,m21:s0.16: cache bc000000
=g11,g21: clo 00000017, clz 00000016
-: dbreak 7000003f, dret 7000003e, eret 42000018
=g16,g21,u6.5,z11.5+1: ext 7c000000
=g16,g21,u6.5,M11.5+1: ins 7c000004
g21,g16: madd 0000001c, maddu 0000001d, msub 0000002e, msubu 0000002f
=g11,g21,g16: max 0000002c, min 0000002d, movn 0000000b, movz 0000000a
=g16,C11: mfdr 7000003d, mfic 70000024
g16,C11: mtdr 7080003d, mtic 70000026
=g11,g16,u6.5: ror 00200002
=g11,g16,g21: rorv 00000046, rotrv 00000046
=g11,g16: seb 7c000420, seh 7c000620, wsbh 7c0000a0, wsbw 7c0000e0, bitrev 7c000520`,
  loongson2: `=f6,f11: abs.ps 46c00005, abs.ps 45600005, mov.ps 46c00006, mov.ps 45600006, neg.ps 46c00007, neg.ps 45600007, pmovmskb 46a00005, biadd 46800005
=f6,f11,f16: add 45c00000, add.ps 46c00000, add.ps 45600000, addu 45800000, and 47c00002, dadd 45e00000, dsll 45a00002, dsra 45e00003, dsrl 45a00003, dsub 45e00001, madd.d 46200018, madd.d 72200018, madd.s 46000018, madd.s 72000018, madd.ps 45600018, madd.ps 72c00018, msub.d 46200019, msub.d 72200019, msub.s 46000019, msub.s 72000019, msub.ps 45600019, msub.ps 72c00019, mul.ps 46c00002, mul.ps 45600002, nmadd.d 4620001a, nmadd.d 7220001a, nmadd.s 4600001a, nmadd.s 7200001a, nmadd.ps 4560001a, nmadd.ps 72c0001a, nmsub.d 4620001b, nmsub.d 7220001b, nmsub.s 4600001b, nmsub.s 7200001b, nmsub.ps 4560001b, nmsub.ps 72c0001b, nor 47a00002, or 45a00000, sll 45800002, sra 45c00003, srl 45800003, sub 45c00001, sub.ps 46c00001, sub.ps 45600001, subu 45800001, xor 47800002, packsshb 47400002, packsswh 47200002, packushb 47600002, paddb 47c00000, paddh 47400000, paddw 47600000, paddd 47e00000, paddsb 47800000, paddsh 47000000, paddusb 47a00000, paddush 47200000, pandn 47e00002, pavgb 46600000, pavgh 46400000, pcmpeqb 46c00001, pcmpeqh 46800001, pcmpeqw 46400001, pcmpgtb 46e00001, pcmpgth 46a00001, pcmpgtw 46600001, pextrh 45c00002, pinsrh_0 47800003, pinsrh_1 47a00003, pinsrh_2 47c00003, pinsrh_3 47e00003, pmaddhw 45e00002, pmaxsh 46800000, pmaxub 46c00000, pminsh 46a00000, pminub 46e00000, pmulhuh 46e00002, pmulhh 46a00002, pmullh 46800002, pmuluw 46c00002, pasubub 45a00001, pshufh 47000002, psllh 46600002, psllw 46400002, psrah 46a00003, psraw 46800003, psrlh 46600003, psrlw 46400003, psubb 47c00001, psubh 47400001, psubw 47600001, psubd 47e00001, psubsb 47800001, psubsh 47000001, psubusb 47a00001, psubush 47200001, punpckhbh 47600003, punpckhhw 47200003, punpckhwd 46e00003, punpcklbh 47400003, punpcklhw 47000003, punpcklwd 46c00003
f11,f16: c.f.ps 46c00030, c.f.ps 45600030, c.un.ps 46c00031, c.un.ps 45600031, c.eq.ps 46c00032, c.eq.ps 45600032, c.ueq.ps 46c00033, c.ueq.ps 45600033, c.olt.ps 46c00034, c.olt.ps 45600034, c.ult.ps 46c00035, c.ult.ps 45600035, c.ole.ps 46c00036, c.ole.ps 45600036, c.ule.ps 46c00037, c.ule.ps 45600037, c.sf.ps 46c00038, c.sf.ps 45600038, c.ngle.ps 46c00039, c.ngle.ps 45600039, c.seq.ps 46c0003a, c.seq.ps 4560003a, c.ngl.ps 46c0003b, c.ngl.ps 4560003b, c.lt.ps 46c0003c, c.lt.ps 4560003c, c.nge.ps 46c0003d, c.nge.ps 4560003d, c.le.ps 46c0003e, c.le.ps 4560003e, c.ngt.ps 46c0003f, c.ngt.ps 4560003f, seq 46a00032, sle 46a0003e, sleu 4680003e, slt 46a0003c, sltu 4680003c, sequ 46800032
=g11,g21,g16: movn 0000000b, movnz 0000000b, movz 0000000a, mult.g 7c000018, mult.g 70000010, multu.g 7c000019, multu.g 70000012, dmult.g 7c00001c, dmult.g 70000011, dmultu.g 7c00001d, dmultu.g 70000013, div.g 7c00001a, div.g 70000014, divu.g 7c00001b, divu.g 70000016, ddiv.g 7c00001e, ddiv.g 70000015, ddivu.g 7c00001f, ddivu.g 70000017, mod.g 7c000022, mod.g 7000001c, modu.g 7c000023, modu.g 7000001e, dmod.g 7c000026, dmod.g 7000001d, dmodu.g 7c000027, dmodu.g 7000001f`,
  loongson3: `=g11,g21: campi 70000075, campv 70000035, ramri 700000f5, cto 70000062, ctz 70000022, dcto 700000e2, dctz 700000a2
g11,g21,g16: camwi 700000b5
g21,g16: gsle 70000026, gsgt 70000027
=g16,g21,g11: gslble c8000010, gslbgt c8000011, gslhle c8000012, gslhgt c8000013, gslwle c8000014, gslwgt c8000015, gsldle c8000016, gsldgt c8000017
g16,g21,g11: gssble e8000010, gssbgt e8000011, gsshle e8000012, gsshgt e8000013, gsswle e8000014, gsswgt e8000015, gssdle e8000016, gssdgt e8000017
=f16,g21,g11: gslwlec1 c8000018, gslwgtc1 c8000019, gsldlec1 c800001a, gsldgtc1 c800001b
f16,g21,g11: gsswlec1 e800001c, gsswgtc1 e800001d, gssdlec1 e800001e, gssdgtc1 e800001f
=f16,m21:s6.8: gslwlc1 c8000004, gslwrc1 c8000005, gsldlc1 c8000006, gsldrc1 c8000007
f16,m21:s6.8: gsswlc1 e8000004, gsswrc1 e8000005, gssdlc1 e8000006, gssdrc1 e8000007
=g16,w21:11:s3.8: gslbx d8000000, gslhx d8000001, gslwx d8000002, gsldx d8000003
g16,w21:11:s3.8: gssbx f8000000, gsshx f8000001, gsswx f8000002, gssdx f8000003
=f16,w21:11:s3.8: gslwxc1 d8000006, gsldxc1 d8000007
f16,w21:11:s3.8: gsswxc1 f8000006, gssdxc1 f8000007
=g0,=g16,m21:s6.9<4: gslq c8000020
g0,g16,m21:s6.9<4: gssq e8000020
=f0,=f16,m21:s6.9<4: gslqc1 c8008020
f0,f16,m21:s6.9<4: gssqc1 e8008020
=f6,f11,f16: add 4b40000c, addu 4b00000c, and 4bc00002, dadd 4b60000c, dsll 4b20000e, dsra 4b60000f, dsrl 4b20000f, dsub 4b60000d, nor 4ba00002, or 4b20000c, sll 4b00000e, sra 4b40000f, srl 4b00000f, sub 4b40000d, subu 4b00000d, xor 4b800002, packsshb 4b400002, packsswh 4b200002, packushb 4b600002, paddb 4bc00000, paddh 4b400000, paddw 4b600000, paddd 4be00000, paddsb 4b800000, paddsh 4b000000, paddusb 4ba00000, paddush 4b200000, pandn 4be00002, pavgb 4b200008, pavgh 4b000008, pcmpeqb 4b800009, pcmpeqh 4b400009, pcmpeqw 4b000009, pcmpgtb 4ba00009, pcmpgth 4b600009, pcmpgtw 4b200009, pextrh 4b40000e, pinsrh_0 4b800003, pinsrh_1 4ba00003, pinsrh_2 4bc00003, pinsrh_3 4be00003, pmaddhw 4b60000e, pmaxsh 4b400008, pmaxub 4b800008, pminsh 4b600008, pminub 4ba00008, pmulhuh 4ba0000a, pmulhh 4b60000a, pmullh 4b40000a, pmuluw 4b80000a, pasubub 4b20000d, pshufh 4b000002, psllh 4b20000a, psllw 4b00000a, psrah 4b60000b, psraw 4b40000b, psrlh 4b20000b, psrlw 4b00000b, psubb 4bc00001, psubh 4b400001, psubw 4b600001, psubd 4be00001, psubsb 4b800001, psubsh 4b000001, psubusb 4ba00001, psubush 4b200001, punpckhbh 4b600003, punpckhhw 4b200003, punpckhwd 4ba0000b, punpcklbh 4b400003, punpcklhw 4b000003, punpcklwd 4b80000b
=g11,g21,g16: movnz 0000000b, gsmult 70000010, gsmultu 70000012, gsdmult 70000011, gsdmultu 70000013, gsdiv 70000014, gsdivu 70000016, gsddiv 70000015, gsddivu 70000017, gsmod 7000001c, gsmodu 7000001e, gsdmod 7000001d, gsdmodu 7000001f
f11,f16: seq 4ba0000c, sle 4ba0000e, sleu 4b80000e, slt 4ba0000d, sltu 4b80000d, sequ 4b80000c
=f6,f11: pmovmskb 4ba0000f, biadd 4b80000f`,
  vr4100: `=g11,g21,g16: dmacc 00000029, dmacchi 00000229, dmacchis 00000629, dmacchiu 00000269, dmacchius 00000669, dmaccs 00000429, dmaccu 00000069, dmaccus 00000469, macc 00000028, maccs 00000428, macchi 00000228, macchis 00000628, macchiu 00000268, macchius 00000668, maccu 00000068, maccus 00000468
g21,g16: dmadd16 00000029, madd16 00000028
-: hibernate 42000023, standby 42000021, suspend 42000022`,
  vr5400: `=f6,f11,Q16.10: add.ob 4800000b!00200000, and.ob 4800000c!00200000, max.ob 48000007!00200000, min.ob 48000006!00200000, mul.ob 48000030!00200000, nor.ob 4800000f!00200000, or.ob 4800000e!00200000, pickf.ob 48000002!00200000, pickt.ob 48000003!00200000, sll.ob 48000010!00200000, srl.ob 48000012!00200000, sub.ob 4800000a!00200000, xor.ob 4800000d!00200000
=f6,f11,f16,u21.3: alni.ob 48000018
f11,Q16.10: c.eq.ob 48000001!00200000, c.lt.ob 48000004!00200000, c.le.ob 48000005!00200000, mula.ob 48000033!00200000, mull.ob 48000433!00200000, muls.ob 48000032!00200000, mulsl.ob 48000432!00200000
-: dbreak 7000003f, dret 7000003e
=g11,g16,u6.5: dror 0020003a, dror32 0020003e, ror 00200002
=g11,g16,g21: drorv 00000056, rorv 00000046
=f6,x16:21: luxc1 4c000005
=g11,g21,g16: macc 00000158, macchi 00000358, macchiu 00000359, maccu 00000159, msac 000001d8, msacu 000001d9, msachi 000003d8, msachiu 000003d9, mul 70000002, mul 00000058, mulhi 00000258, mulhiu 00000259, muls 000000d8, mulsu 000000d9, mulshi 000002d8, mulshiu 000002d9, mulu 00000059
g21,g16: madd 70000000, maddu 70000001, msub 70000004, msubu 70000005
=g16,u1.5: mfps 4000c800, mfpc 4000c801
=g16,C11: mfdr 7000003d
g16,u1.5: mtps 4080c800, mtpc 4080c801
g16,C11: mtdr 7080003d
=f6: rach.ob 4a00003f, racl.ob 4800003f, racm.ob 4900003f
=f6,Q16.10: rzu.ob 48000020!00200000
=f6,f11,f16: shfl.mixh.ob 4980001f, shfl.mixl.ob 49c0001f, shfl.pach.ob 4900001f, shfl.pacl.ob 4940001f
f11,x16:21: suxc1 4c00000d
f11: wach.ob 4a00003e
f11,f16: wacl.ob 4800003e
u6.19: wait 42000020`,
  sb1: `=f6,f11,f16: div.ps 46c00003
=f6,f11: recip.ps 46c00015, rsqrt.ps 46c00016, sqrt.ps 46c00004`,
  xlr: `=g11,g21,g16: daddwc 70000038
+g16,g21: ldaddw 70000010, ldaddwu 70000011, ldaddd 70000012, swapw 70000014, swapwu 70000015, swapd 70000016
=g16,g21: mfcr 70000018
g16,g21: mtcr 70000019`,
  tx39: `u16.5,m21:s0.16: pref cc000000, cache bc000000
b0.16: bc1fl 45020000, bc1tl 45030000, bc0fl 41020000, bc0tl 41030000, bc2fl 49020000, bc2tl 49030000, bc3fl 4d020000, bc3tl 4d030000
g21,g16,b0.16: beql 50000000, bnel 54000000
g21,b0.16: bgezl 04030000, bgezall 04130000, bgtzl 5c000000, blezl 58000000, bltzl 04020000, bltzall 04120000
-: deret 4200001f, sdbbp 0000000e, sync 0000000f, rfe 42000010
=g11,g21,g16: dmult 0000001c, dmultu 0000001d, madd 70000000, maddu 70000001, mult 00000018, multu 00000019
g21,g16: madd 70000000, maddu 70000001
u16.10: sdbbp 0000000e
u16.10,u6.10: sdbbp 0000000e`,
  r4650: `g21,g16: mad 70000000, madu 70000001
=g11,g21,g16: mul 70000002`,
  r4010: `-: flushi bc010000, flushd bc020000, flushid bc030000, waiti 42000020
m21:s0.16: wb bc040000
g21,g16: madd 0000001c, maddu 0000001d, msub 0000001e, msubu 0000001f
=g11,g21: ffc 0000000b, ffs 0000000a
=g11,g21,g16: selsl 00000005, selsr 00000001
=g16,g21,s0.16: addciu 70000000`,
};

/** The same instructions in micro-MIPS code (first halfword in the upper bits). */
export const MICRO: Record<string, string> = {
  cop: `=g21,016,u11.3: mfc0 000000fc
g21,016,u11.3: mtc0 000002fc
=g21,C16: mfc2 00004d3c, mfhc2 00008d3c, cfc2 0000cd3c
g21,C16: mtc2 00005d3c, mthc2 00009d3c, ctc2 0000dd3c
=g21,N16: rdpgpr 0000e17c
N21,g16: wrpgpr 0000f17c`,
  cop64: `=g21,016,u11.3: dmfc0 580000fc
g21,016,u11.3: dmtc0 580002fc
=g21,C16: dmfc2 00006d3c
g21,C16: dmtc2 00007d3c`,
  copold: `C21,m16:s0.12: lwc2 20000000, ldc2 20002000, swc2 20008000, sdc2 2000a000`,
  cop6: `C21,m16:s0.11: lwc2 20000000, ldc2 20002000, swc2 20008000, sdc2 2000a000`,
  mic: `u21.5,m16:s0.9: cachee 6000a600, prefe 6000a400`,
  micold: `=g21,m16:s0.12: ll 60003000
+g21,m16:s0.12: sc 6000b000
u21.5,m16:s0.12: pref 60002000, cache 20006000
u11.5,x21:16: prefx 540001a0
=f11,x21:16: ldxc1 540000c8, luxc1 54000148
f11,x21:16: sdxc1 54000108, suxc1 54000188
=f11,f6,f16,f21: nmadd.s 54000002, nmadd.d 5400000a, nmadd.ps 54000012, nmsub.s 54000022, nmsub.d 5400002a, nmsub.ps 54000032`,
  mic6: `=g21,m16:s0.9: ll 60003000
+g21,m16:s0.9: sc 6000b000
u21.5,m16:s0.9: pref 60002000, cache 20006000`,
  mic64: `=g21,m16:s0.12: ldp 20004000
g21,m16:s0.12: sdp 2000c000
=g21,g16,u11.5: dsra32 58000088
=L21,m16:s0.12: ldm 20007000
L21,m16:s0.12: sdm 2000f000`,
  micold64: `=g21,m16:s0.12: lld 60007000
+g21,m16:s0.12: scd 6000f000, ldl 60004000, ldr 60005000
g21,m16:s0.12: sdl 6000c000, sdr 6000d000
=g21,g16,s6.10: daddi 5800001c
g16,g21: dmult 58008b3c, dmultu 58009b3c`,
  mic664: `=g21,m16:s0.9: lld 60007000
+g21,m16:s0.9: scd 6000f000`,
  dsp: `+a14,g16,g21: madd 00000abc, maddu 00001abc, msub 00002abc, msubu 00003abc, dpaq_sa.l.w 000012bc, dpaq_s.w.ph 000002bc, dpau.h.qbl 000020bc, dpau.h.qbr 000030bc, dpsq_sa.l.w 000016bc, dpsq_s.w.ph 000006bc, dpsu.h.qbl 000024bc, dpsu.h.qbr 000034bc, maq_sa.w.phl 00003a7c, maq_sa.w.phr 00002a7c, maq_s.w.phl 00001a7c, maq_s.w.phr 00000a7c, mulsaq_s.w.ph 00003cbc, dpa.w.ph 000000bc, dpaqx_s.w.ph 000022bc, dpaqx_sa.w.ph 000032bc, dpax.w.ph 000010bc, dps.w.ph 000004bc, dpsqx_s.w.ph 000026bc, dpsqx_sa.w.ph 000036bc, dpsx.w.ph 000014bc, mulsa.w.ph 00002cbc
=g16,a14: mfhi 0000007c, mflo 0000107c
g16,a14: mthi 0000207c, mtlo 0000307c
=a14,g16,g21: mult 00000cbc, multu 00001cbc
=g21,g16: absq_s.ph 0000113c, absq_s.w 0000213c, bitrev 0000313c, precequ.ph.qbla 0000733c, precequ.ph.qbl 0000713c, precequ.ph.qbra 0000933c, precequ.ph.qbr 0000913c, preceq.w.phl 0000513c, preceq.w.phr 0000613c, preceu.ph.qbla 0000b33c, preceu.ph.qbl 0000b13c, preceu.ph.qbra 0000d33c, preceu.ph.qbr 0000d13c, raddu.w.qb 0000f13c, replv.ph 0000033c, replv.qb 0000133c, absq_s.qb 0000013c
+g21,g16: insv 0000413c
=g11,g16,g21: addq.ph 0000000d, addq_s.ph 0000040d, addq_s.w 00000305, addsc 00000385, addu.qb 000000cd, addu_s.qb 000004cd, addwc 000003c5, cmpgu.eq.qb 000000c5, cmpgu.le.qb 00000145, cmpgu.lt.qb 00000105, modsub 00000295, muleq_s.w.phl 00000025, muleq_s.w.phr 00000065, muleu_s.ph.qbl 00000095, muleu_s.ph.qbr 000000d5, mulq_rs.ph 00000115, packrl.ph 000001ad, pick.ph 0000022d, pick.qb 000001ed, precrq.ph.w 000000ed, precrq.qb.ph 000000ad, precrq_rs.ph.w 0000012d, precrqu_s.qb.ph 0000016d, subq.ph 0000020d, subq_s.ph 0000060d, subq_s.w 00000345, subu.qb 000002cd, subu_s.qb 000006cd, addqh.ph 0000004d, addqh_r.ph 0000044d, addqh.w 0000008d, addqh_r.w 0000048d, addu.ph 0000010d, addu_s.ph 0000050d, adduh.qb 0000014d, adduh_r.qb 0000054d, cmpgdu.eq.qb 00000185, cmpgdu.lt.qb 000001c5, cmpgdu.le.qb 00000205, mul.ph 0000002d, mul_s.ph 0000042d, mulq_rs.w 00000195, mulq_s.ph 00000155, mulq_s.w 000001d5, precr.qb.ph 0000006d, subu.ph 0000030d, subu_s.ph 0000070d, subuh.qb 0000034d, subuh_r.qb 0000074d, subqh.ph 0000024d, subqh_r.ph 0000064d, subqh.w 0000028d, subqh_r.w 0000068d
b0.16: bposge32 43600000, bposge32c 43200000
=g11,g21,g16: shllv.ph 0000000e, shllv_s.ph 0000040e
=g11,g16,g21: cmpgu.eq.qb 580000c5, cmpgu.lt.qb 58000105, cmpgu.le.qb 58000145
g16,g21: cmp.eq.ph 00000005, cmp.le.ph 00000085, cmp.lt.ph 00000045, cmpu.eq.qb 00000245, cmpu.le.qb 000002c5, cmpu.lt.qb 00000285
=g21,a14,u16.5: extpdp 0000367c, extp 0000267c, extr_rs.w 00002e7c, extr_r.w 00001e7c, extr_s.h 00003e7c, extr.w 00000e7c
=g21,a14,g16: extpdpv 000038bc, extpv 000028bc, extrv_rs.w 00002ebc, extrv_r.w 00001ebc, extrv_s.h 00003ebc, extrv.w 00000ebc
=g11,x21:16: lbux 00000225, lhx 00000165, lwx 000001a5
g16,+a14: mthlip 0000027c
=g21,u14.7: rddsp 0000067c
=g11,s16.10: repl.ph 0000003d
=g21,u13.8: repl.qb 000005fc
+a14,s16.6: shilo 0000001d
+a14,g16: shilov 0000127c
=g21,g16,u12.4: shll.ph 000003b5, shll_s.ph 00000bb5, shra.ph 00000335, shra_r.ph 00000735, shrl.ph 000003fc
=g21,g16,u13.3: shll.qb 0000087c, shrl.qb 0000187c, shra.qb 000001fc, shra_r.qb 000011fc
=g21,g16,u11.5: shll_s.w 000003f5, shra_r.w 000002f5
=g11,g21,g16: shllv.ph 0000038d, shllv.qb 00000395, shllv_s.ph 0000078d, shllv_s.w 000003d5, shrav.ph 0000018d, shrav_r.ph 0000058d, shrav_r.w 000002d5, shrlv.qb 00000355, shrav.qb 000001cd, shrav_r.qb 000005cd, shrlv.ph 00000315
g21,u14.7: wrdsp 0000167c
+g21,g16,u11.5: append 00000215, precr_sra.ph.w 000003cd, precr_sra_r.ph.w 000007cd, prepend 00000255
+g21,g16,u14.2: balign 000008bc`,
  mt: `-: dmt 0000057c, dvpe 0000157c, emt 0000257c, evpe 0000357c
=g21: dmt 0000057c, dvpe 0000157c, emt 0000257c, evpe 0000357c
=g11,g16,g21: fork 00000027
=g16,u21.5,u10.1,u4.3,u9.1: mftr 0000000e
g21,u16.5,u10.1,u4.3,u9.1: mttr 00000006
=g16,C21,u4.3: mftc0 0000000e
=g16,N21: mftgpr 0000040e
=g16: mftlo 0000041e, mfthi 0020041e, mftacx 0040041e, mftdsp 0200041e
=g16,a23: mftlo 0000041e, mfthi 0020041e, mftacx 0040041e
=g16,f21: mftc1 0000042e, mfthc1 0000062e
=g16,C21: cftc1 0000043e, mftc2 0000044e, mfthc2 0000064e, cftc2 0000045e
g21,C16,u4.3: mttc0 00000006
g21,N16: mttgpr 00000406
g21: mttlo 00000416, mtthi 00010416, mttacx 00020416, mttdsp 00100416
g21,a18: mttlo 00000416, mtthi 00010416, mttacx 00020416
g21,f16: mttc1 00000426, mtthc1 00000626
g21,C16: cttc1 00000436, mttc2 00000446, mtthc2 00000646, cttc2 00000456
g21: yield 000009bc
=g16,g21: yield 000009bc`,
  mcu: `u21.3,m16:s0.12: aclr 2000b000, aset 20003000
-: iret 0000d37c`,
  virt: `-: hypcall 0000c37c, tlbginv 0000417c, tlbginvf 0000517c, tlbgp 0000017c, tlbgr 0000117c, tlbgwi 0000217c, tlbgwr 0000317c
u16.10: hypcall 0000c37c
=g21,016: mfgc0 000004fc
=g21,016,u11.3: mfgc0 000004fc
g21,016: mtgc0 000006fc
g21,016,u11.3: mtgc0 000006fc`,
  virt64: `=g21,016: dmfgc0 580004fc
=g21,016,u11.3: dmfgc0 580004fc
g21,016: dmtgc0 580006fc
g21,016,u11.3: dmtgc0 580006fc`,
  xpa: `=g21,016: mfhc0 000000f4, mfhgc0 000004f4
=g21,016,u11.3: mfhc0 000000f4, mfhgc0 000004f4
g21,016: mthc0 000002f4, mthgc0 000006f4
g21,016,u11.3: mthc0 000002f4, mthgc0 000006f4`,
  ginv: `-: tlbinv 0000437c, tlbinvf 0000537c
g16: ginvi 0000617c
g16,u9.2: ginvt 0000717c`,
  eva: `=g21,m16:s0.9: lbue 60006000, lhue 60006200, lbe 60006800, lhe 60006a00, lle 60006c00, lwe 60006e00, lwle 60006400, lwre 60006600
g21,m16:s0.9: sbe 6000a800, she 6000aa00, swe 6000ae00, swle 6000a000, swre 6000a200
+g21,m16:s0.9: sce 6000ac00`,
  msa: `=v6,v11,v16: sll.{bhwd} 5800001a+200000, sra.{bhwd} 5880001a+200000, srl.{bhwd} 5900001a+200000, bclr.{bhwd} 5980001a+200000, bset.{bhwd} 5a00001a+200000, bneg.{bhwd} 5a80001a+200000, addv.{bhwd} 5800002a+200000, subv.{bhwd} 5880002a+200000, max_s.{bhwd} 5900002a+200000, max_u.{bhwd} 5980002a+200000, min_s.{bhwd} 5a00002a+200000, min_u.{bhwd} 5a80002a+200000, max_a.{bhwd} 5b00002a+200000, min_a.{bhwd} 5b80002a+200000, ceq.{bhwd} 5800003a+200000, clt_s.{bhwd} 5900003a+200000, clt_u.{bhwd} 5980003a+200000, cle_s.{bhwd} 5a00003a+200000, cle_u.{bhwd} 5a80003a+200000, add_a.{bhwd} 58000003+200000, adds_a.{bhwd} 58800003+200000, adds_s.{bhwd} 59000003+200000, adds_u.{bhwd} 59800003+200000, ave_s.{bhwd} 5a000003+200000, ave_u.{bhwd} 5a800003+200000, aver_s.{bhwd} 5b000003+200000, aver_u.{bhwd} 5b800003+200000, subs_s.{bhwd} 58000013+200000, subs_u.{bhwd} 58800013+200000, subsus_u.{bhwd} 59000013+200000, subsuu_s.{bhwd} 59800013+200000, asub_s.{bhwd} 5a000013+200000, asub_u.{bhwd} 5a800013+200000, mulv.{bhwd} 58000023+200000, div_s.{bhwd} 5a000023+200000, div_u.{bhwd} 5a800023+200000, mod_s.{bhwd} 5b000023+200000, mod_u.{bhwd} 5b800023+200000, dotp_s.{hwd} 58200033+200000, dotp_u.{hwd} 58a00033+200000, pckev.{bhwd} 5900000b+200000, pckod.{bhwd} 5980000b+200000, ilvl.{bhwd} 5a00000b+200000, ilvr.{bhwd} 5a80000b+200000, ilvev.{bhwd} 5b00000b+200000, ilvod.{bhwd} 5b80000b+200000, srar.{bhwd} 5880001b+200000, srlr.{bhwd} 5900001b+200000, hadd_s.{hwd} 5a20001b+200000, hadd_u.{hwd} 5aa0001b+200000, hsub_s.{hwd} 5b20001b+200000, hsub_u.{hwd} 5ba0001b+200000, and.v 5800002e, or.v 5820002e, nor.v 5840002e, xor.v 5860002e, fcaf.{wd} 58000026+200000, fcun.{wd} 58400026+200000, fceq.{wd} 58800026+200000, fcueq.{wd} 58c00026+200000, fclt.{wd} 59000026+200000, fcult.{wd} 59400026+200000, fcle.{wd} 59800026+200000, fcule.{wd} 59c00026+200000, fsaf.{wd} 5a000026+200000, fsun.{wd} 5a400026+200000, fseq.{wd} 5a800026+200000, fsueq.{wd} 5ac00026+200000, fslt.{wd} 5b000026+200000, fsult.{wd} 5b400026+200000, fsle.{wd} 5b800026+200000, fsule.{wd} 5bc00026+200000, fadd.{wd} 58000036+200000, fsub.{wd} 58400036+200000, fmul.{wd} 58800036+200000, fdiv.{wd} 58c00036+200000, fexp2.{wd} 59c00036+200000, fexdo.{hw} 5a000036+200000, ftq.{hw} 5a800036+200000, fmin.{wd} 5b000036+200000, fmin_a.{wd} 5b400036+200000, fmax.{wd} 5b800036+200000, fmax_a.{wd} 5bc00036+200000, fcor.{wd} 5840000e+200000, fcune.{wd} 5880000e+200000, fcne.{wd} 58c0000e+200000, mul_q.{hw} 5900000e+200000, fsor.{wd} 5a40000e+200000, fsune.{wd} 5a80000e+200000, fsne.{wd} 5ac0000e+200000, mulr_q.{hw} 5b00000e+200000
=v6,v11,u16.3: slli.b 58700012, srai.b 58f00012, srli.b 59700012, bclri.b 59f00012, bseti.b 5a700012, bnegi.b 5af00012, sat_s.b 58700022, sat_u.b 58f00022, srari.b 59700022, srlri.b 59f00022
=v6,v11,u16.4: slli.h 58600012, srai.h 58e00012, srli.h 59600012, bclri.h 59e00012, bseti.h 5a600012, bnegi.h 5ae00012, sat_s.h 58600022, sat_u.h 58e00022, srari.h 59600022, srlri.h 59e00022
=v6,v11,u16.5: slli.w 58400012, srai.w 58c00012, srli.w 59400012, bclri.w 59c00012, bseti.w 5a400012, bnegi.w 5ac00012, addvi.{bhwd} 58000029+200000, subvi.{bhwd} 58800029+200000, maxi_u.{bhwd} 59800029+200000, mini_u.{bhwd} 5a800029+200000, clti_u.{bhwd} 59800039+200000, clei_u.{bhwd} 5a800039+200000, sat_s.w 58400022, sat_u.w 58c00022, srari.w 59400022, srlri.w 59c00022
=v6,v11,u16.6: slli.d 58000012, srai.d 58800012, srli.d 59000012, bclri.d 59800012, bseti.d 5a000012, bnegi.d 5a800012, sat_s.d 58000022, sat_u.d 58800022, srari.d 59000022, srlri.d 59800022
+v6,v11,v16: binsl.{bhwd} 5b00001a+200000, binsr.{bhwd} 5b80001a+200000, maddv.{bhwd} 58800023+200000, msubv.{bhwd} 59000023+200000, dpadd_s.{hwd} 59200033+200000, dpadd_u.{hwd} 59a00033+200000, dpsub_s.{hwd} 5a200033+200000, dpsub_u.{hwd} 5aa00033+200000, vshf.{bhwd} 5800001b+200000, bmnz.v 5880002e, bmz.v 58a0002e, bsel.v 58c0002e, fmadd.{wd} 59000036+200000, fmsub.{wd} 59400036+200000, madd_q.{hw} 5940000e+200000, msub_q.{hw} 5980000e+200000, maddr_q.{hw} 5b40000e+200000, msubr_q.{hw} 5b80000e+200000
+v6,v11,u16.3: binsli.b 5b700012, binsri.b 5bf00012
+v6,v11,u16.4: binsli.h 5b600012, binsri.h 5be00012
+v6,v11,u16.5: binsli.w 5b400012, binsri.w 5bc00012
+v6,v11,u16.6: binsli.d 5b000012, binsri.d 5b800012
=v6,v11,s16.5: maxi_s.{bhwd} 59000029+200000, mini_s.{bhwd} 5a000029+200000, ceqi.{bhwd} 58000039+200000, clti_s.{bhwd} 59000039+200000, clei_s.{bhwd} 5a000039+200000
=v6,m11:s16.10: ld.b 58000007
=v6,m11:s16.10<1: ld.h 58000017
=v6,m11:s16.10<2: ld.w 58000027
=v6,m11:s16.10<3: ld.d 58000037
v6,m11:s16.10: st.b 5800000f
v6,m11:s16.10<1: st.h 5800001f
v6,m11:s16.10<2: st.w 5800002f
v6,m11:s16.10<3: st.d 5800003f
+v6,v11,j16: sld.{bhwd} 5800000b+200000
+v6,v11,i16.4: sldi.b 58000016
+v6,v11,i16.3: sldi.h 58200016
+v6,v11,i16.2: sldi.w 58300016
+v6,v11,i16.1: sldi.d 58380016
=v6,v11,j16: splat.{bhwd} 5880000b+200000
=v6,v11,i16.4: splati.b 58400016
=v6,v11,i16.3: splati.h 58600016
=v6,v11,i16.2: splati.w 58700016
=v6,v11,i16.1: splati.d 58780016
=v6,v11,u16.8: andi.b 58000001, ori.b 59000001, nori.b 5a000001, xori.b 5b000001, shf.{bhw} 58000021+1000000
+v6,v11,u16.8: bmnzi.b 58000011, bmzi.b 59000011, bseli.b 5a000011
v16,b0.16: bnz.v 81e00000, bz.v 81600000, bnz.{bhwd} 83800000+200000, bz.{bhwd} 83000000+200000
=v6,g11: fill.{bhw} 5b00002e+10000
=v6,v11: pcnt.{bhwd} 5b04002e+10000, nloc.{bhwd} 5b08002e+10000, nlzc.{bhwd} 5b0c002e+10000, fclass.{wd} 5b20002e+10000, ftrunc_s.{wd} 5b22002e+10000, ftrunc_u.{wd} 5b24002e+10000, fsqrt.{wd} 5b26002e+10000, frsqrt.{wd} 5b28002e+10000, frcp.{wd} 5b2a002e+10000, frint.{wd} 5b2c002e+10000, flog2.{wd} 5b2e002e+10000, fexupl.{wd} 5b30002e+10000, fexupr.{wd} 5b32002e+10000, ffql.{wd} 5b34002e+10000, ffqr.{wd} 5b36002e+10000, ftint_s.{wd} 5b38002e+10000, ftint_u.{wd} 5b3a002e+10000, ffint_s.{wd} 5b3c002e+10000, ffint_u.{wd} 5b3e002e+10000, move.v 58be0016
=g6,v11,i16.4: copy_s.b 58800016, copy_u.b 58c00016
=g6,v11,i16.3: copy_s.h 58a00016, copy_u.h 58e00016
=g6,v11,i16.2: copy_s.w 58b00016, copy_u.w 58f00016
+v6,i16.4,g11: insert.b 59000016
+v6,i16.3,g11: insert.h 59200016
+v6,i16.2,g11: insert.w 59300016
+v6,i16.4,v11,"[0]": insve.b 59400016
+v6,i16.3,v11,"[0]": insve.h 59600016
+v6,i16.2,v11,"[0]": insve.w 59700016
+v6,i16.1,v11,"[0]": insve.d 59780016
=v6,s11.10: ldi.{bhwd} 5b000039+200000
q6,g11: ctcmsa 583e0016
=g6,q11: cfcmsa 587e0016
=g11,g16,g21,u6.2+1: lsa 00000020`,
  msa64: `=v6,g11: fill.d 5b03002e
=g6,v11,i16.1: copy_s.d 58b80016, copy_u.d 58f80016
+v6,i16.1,g11: insert.d 59380016
=g11,g16,g21,u6.2+1: dlsa 58000020`,
};
