// Names of what hardware instructions and fixed addresses designate: x86 ports, MSRs, CPUID leaves and VMCS fields, ARM
// coprocessor registers, PowerPC, MIPS, LoongArch and Xtensa special registers, the system block of the Cortex-M, the
// registers of PCs and game consoles. Facts taken from the public documentation of each manufacturer or community.
import type { Chip, Field, Peripheral, Register } from './chips.ts';

type Table = Map<number, string>;
/** “10 TIME_STAMP_COUNTER|1b IA32_APIC_BASE”: numbers in hexadecimal; “200+2*8 NAME#” repeats with a step, “323+1*29#3 NAME#” counts from 3. */
function table(s: string): Table {
  const m: Table = new Map();
  for (const x of s.split('|')) {
    const i = x.indexOf(' '), k = x.slice(0, i), n = x.slice(i + 1), r = /^([0-9a-f]+)\+([0-9a-f]+)\*(\d+)(?:#(\d+))?$/.exec(k);
    if (r) for (let j = 0; j < Number(r[3]); j++) m.set(parseInt(r[1], 16) + j * parseInt(r[2], 16), n.replace('#', String(j + Number(r[4] ?? 0)))); else m.set(parseInt(k, 16), n);
  }
  return m;
}
const lazy = (s: string): (() => Table) => { let t: Table | undefined; return () => (t ??= table(s)); };
/** “PE 0|WP 16|IOPL 12:2” */
const fields = (s: string): Field[] => s.split('|').map((x) => { const m = /^(\S+) (\d+)(?::(\d+))?$/.exec(x)!; return { name: m[1], lsb: Number(m[2]), width: Number(m[3] ?? 1) }; });

// ───── x86 ─────
const PORT = lazy('0+2*4 DMA1 channel # address|1+2*4 DMA1 channel # count|8 DMA1 command and status|9 DMA1 request|a DMA1 mask|b DMA1 mode|c DMA1 flip-flop|d DMA1 reset|e DMA1 clear masks|f DMA1 all masks|20 PIC1 command|21 PIC1 mask|2e Super I/O index|2f Super I/O data|40 PIT channel 0|41 PIT channel 1|42 PIT channel 2 (speaker)|43 PIT mode|4e Super I/O index (second)|4f Super I/O data (second)|60 keyboard controller data|61 system control B (speaker, NMI)|62 embedded controller data|64 keyboard controller command and status|66 embedded controller command and status|70 CMOS/RTC index (NMI mask)|71 CMOS/RTC data|72 extended CMOS index|73 extended CMOS data|74 CMOS/RTC index (alias)|75 CMOS/RTC data (alias)|76 extended CMOS index (alias)|77 extended CMOS data (alias)|80 POST code|81 DMA page, channel 2|82 DMA page, channel 3|83 DMA page, channel 1|87 DMA page, channel 0|89 DMA page, channel 6|8a DMA page, channel 7|8b DMA page, channel 5|92 system control A (A20, fast reset)|a0 PIC2 command|a1 PIC2 mask|b2 APM control (raises an SMI)|b3 APM status|c0+2*8 DMA2 address and count #|d0 DMA2 command and status|d2 DMA2 request|d4 DMA2 mask|d6 DMA2 mode|d8 DMA2 flip-flop|da DMA2 reset|dc DMA2 clear masks|de DMA2 all masks|e9 Bochs/QEMU debug output|ed I/O delay|f0 FPU busy clear|f1 FPU reset|170 IDE 2 data|171 IDE 2 error/features|172 IDE 2 sector count|173 IDE 2 LBA low|174 IDE 2 LBA mid|175 IDE 2 LBA high|176 IDE 2 drive|177 IDE 2 command and status|1ce Bochs VBE index|1cf Bochs VBE data|1f0 IDE 1 data|1f1 IDE 1 error/features|1f2 IDE 1 sector count|1f3 IDE 1 LBA low|1f4 IDE 1 LBA mid|1f5 IDE 1 LBA high|1f6 IDE 1 drive|1f7 IDE 1 command and status|201 joystick|220 Sound Blaster FM address|221 Sound Blaster FM data|224 Sound Blaster mixer address|225 Sound Blaster mixer data|226 Sound Blaster DSP reset|22a Sound Blaster DSP read|22c Sound Blaster DSP write|22e Sound Blaster DSP status|278 LPT2 data|279 LPT2 status (PnP address)|27a LPT2 control|2e8+1*8 COM4 +#|2f8+1*8 COM2 +#|330 MPU-401 data|331 MPU-401 command|376 IDE 2 control|378 LPT1 data|379 LPT1 status|37a LPT1 control|388 AdLib address|389 AdLib data|3b4 MDA CRTC index|3b5 MDA CRTC data|3b8 MDA mode|3ba MDA status|3bc LPT (MDA) data|3c0 VGA attribute|3c1 VGA attribute read|3c2 VGA misc output|3c4 VGA sequencer index|3c5 VGA sequencer data|3c6 VGA DAC mask|3c7 VGA DAC read index|3c8 VGA DAC write index|3c9 VGA DAC data|3cc VGA misc output read|3ce VGA graphics index|3cf VGA graphics data|3d4 VGA CRTC index|3d5 VGA CRTC data|3d8 CGA mode|3d9 CGA color|3da VGA status|3e8+1*8 COM3 +#|3f2 floppy digital output|3f4 floppy status|3f5 floppy data|3f6 IDE 1 control|3f7 floppy rate and change|3f8+1*8 COM1 +#|402 QEMU/OVMF debug output|4d0 PIC1 edge/level|4d1 PIC2 edge/level|501 QEMU exit device|510 QEMU fw_cfg selector|511 QEMU fw_cfg data|514 QEMU fw_cfg DMA high|518 QEMU fw_cfg DMA low|600 ACPI PM1 (QEMU)|604 ACPI PM1 control (QEMU: power off)|608 ACPI PM timer (QEMU)|c00 AMD PCI interrupt index|c01 AMD PCI interrupt data|cd6 AMD power management index|cd7 AMD power management data|cf8 PCI configuration address|cf9 reset control|cfc PCI configuration data|cfd PCI configuration data +1|cfe PCI configuration data +2|cff PCI configuration data +3|1800 ACPI PM1 (Intel)|1804 ACPI PM1 control (Intel)|1808 ACPI PM timer (Intel)|1830 SMI enable (Intel)|5658 VMware backdoor|5659 VMware backdoor (bulk)');
export const portName = (n: number) => PORT().get(n);
const MSR = lazy('0 P5_MC_ADDR|1 P5_MC_TYPE|6 MONITOR_FILTER_SIZE|10 TIME_STAMP_COUNTER|17 PLATFORM_ID|1b APIC_BASE|2a EBL_CR_POWERON|33 TEST_CTRL|34 SMI_COUNT|35 CORE_THREAD_COUNT|3a FEATURE_CONTROL|3b TSC_ADJUST|48 SPEC_CTRL|49 PRED_CMD|4e PPIN_CTL|4f PPIN|79 BIOS_UPDT_TRIG (microcode loading)|8b BIOS_SIGN_ID (microcode revision)|9b SMM_MONITOR_CTL|9e SMBASE|c1+1*10 PMC#|cd FSB_FREQ|ce PLATFORM_INFO|e1 UMWAIT_CONTROL|e2 PKG_CST_CONFIG_CONTROL|e7 MPERF|e8 APERF|fe MTRRCAP|10a ARCH_CAPABILITIES|10b FLUSH_CMD|11e BBL_CR_CTL3|122 TSX_CTRL|123 MCU_OPT_CTRL|13c FEATURE_CONFIG (AES-NI lock)|140 MISC_FEATURES_ENABLES|174 SYSENTER_CS|175 SYSENTER_ESP|176 SYSENTER_EIP|179 MCG_CAP|17a MCG_STATUS|17b MCG_CTL|186+1*10 PERFEVTSEL#|194 FLEX_RATIO|198 PERF_STATUS|199 PERF_CTL|19a CLOCK_MODULATION|19b THERM_INTERRUPT|19c THERM_STATUS|1a0 MISC_ENABLE|1a2 TEMPERATURE_TARGET|1a4 MISC_FEATURE_CONTROL (prefetchers)|1a6 OFFCORE_RSP_0|1a7 OFFCORE_RSP_1|1aa MISC_PWR_MGMT|1ad TURBO_RATIO_LIMIT|1b0 ENERGY_PERF_BIAS|1b1 PACKAGE_THERM_STATUS|1b2 PACKAGE_THERM_INTERRUPT|1c4 XFD|1c5 XFD_ERR|1c8 LBR_SELECT|1c9 LASTBRANCH_TOS|1d9 DEBUGCTL|1db LASTBRANCHFROMIP|1dc LASTBRANCHTOIP|1f2 SMRR_PHYSBASE|1f3 SMRR_PHYSMASK|1f8 PLATFORM_DCA_CAP|1fc POWER_CTL|200+2*10 MTRR_PHYSBASE#|201+2*10 MTRR_PHYSMASK#|250 MTRR_FIX64K_00000|258 MTRR_FIX16K_80000|259 MTRR_FIX16K_A0000|268 MTRR_FIX4K_C0000|269 MTRR_FIX4K_C8000|26a MTRR_FIX4K_D0000|26b MTRR_FIX4K_D8000|26c MTRR_FIX4K_E0000|26d MTRR_FIX4K_E8000|26e MTRR_FIX4K_F0000|26f MTRR_FIX4K_F8000|277 PAT|280+1*32 MC#_CTL2|2e0 NO_EVICT_MODE|2ff MTRR_DEF_TYPE|309+1*7 FIXED_CTR#|345 PERF_CAPABILITIES|38d FIXED_CTR_CTRL|38e PERF_GLOBAL_STATUS|38f PERF_GLOBAL_CTRL|390 PERF_GLOBAL_STATUS_RESET|391 PERF_GLOBAL_STATUS_SET|3f1 PEBS_ENABLE|3f6 PEBS_LD_LAT|400+4*32 MC#_CTL|401+4*32 MC#_STATUS|402+4*32 MC#_ADDR|403+4*32 MC#_MISC|480 VMX_BASIC|481 VMX_PINBASED_CTLS|482 VMX_PROCBASED_CTLS|483 VMX_EXIT_CTLS|484 VMX_ENTRY_CTLS|485 VMX_MISC|486 VMX_CR0_FIXED0|487 VMX_CR0_FIXED1|488 VMX_CR4_FIXED0|489 VMX_CR4_FIXED1|48a VMX_VMCS_ENUM|48b VMX_PROCBASED_CTLS2|48c VMX_EPT_VPID_CAP|48d VMX_TRUE_PINBASED_CTLS|48e VMX_TRUE_PROCBASED_CTLS|48f VMX_TRUE_EXIT_CTLS|490 VMX_TRUE_ENTRY_CTLS|491 VMX_VMFUNC|492 VMX_PROCBASED_CTLS3|500 SGX_SVN_STATUS|560 RTIT_OUTPUT_BASE|561 RTIT_OUTPUT_MASK_PTRS|570 RTIT_CTL|571 RTIT_STATUS|572 RTIT_CR3_MATCH|600 DS_AREA|601 VR_CURRENT_CONFIG|606 RAPL_POWER_UNIT|610 PKG_POWER_LIMIT|611 PKG_ENERGY_STATUS|614 PKG_POWER_INFO|618 DRAM_POWER_LIMIT|619 DRAM_ENERGY_STATUS|638 PP0_POWER_LIMIT|639 PP0_ENERGY_STATUS|641 PP1_ENERGY_STATUS|6a0 U_CET|6a2 S_CET|6a4+1*4 PL#_SSP|6a8 INTERRUPT_SSP_TABLE_ADDR|6e0 TSC_DEADLINE|6e1 PKRS|770 PM_ENABLE|771 HWP_CAPABILITIES|772 HWP_REQUEST_PKG|774 HWP_REQUEST|777 HWP_STATUS|802 X2APIC_APICID|803 X2APIC_VERSION|808 X2APIC_TPR|80a X2APIC_PPR|80b X2APIC_EOI|80d X2APIC_LDR|80f X2APIC_SIVR|810+1*8 X2APIC_ISR#|818+1*8 X2APIC_TMR#|820+1*8 X2APIC_IRR#|828 X2APIC_ESR|82f X2APIC_LVT_CMCI|830 X2APIC_ICR|832 X2APIC_LVT_TIMER|833 X2APIC_LVT_THERMAL|834 X2APIC_LVT_PMI|835 X2APIC_LVT_LINT0|836 X2APIC_LVT_LINT1|837 X2APIC_LVT_ERROR|838 X2APIC_INIT_COUNT|839 X2APIC_CUR_COUNT|83e X2APIC_DIV_CONF|83f X2APIC_SELF_IPI|981 TME_CAPABILITY|982 TME_ACTIVATE|c80 DEBUG_INTERFACE|c81 L3_QOS_CFG|c8d QM_EVTSEL|c8e QM_CTR|c8f PQR_ASSOC|da0 XSS|40000000 Hyper-V GUEST_OS_ID|40000001 Hyper-V HYPERCALL|40000002 Hyper-V VP_INDEX|40000003 Hyper-V RESET|40000010 Hyper-V VP_RUNTIME|40000020 Hyper-V TIME_REF_COUNT|40000021 Hyper-V REFERENCE_TSC|40000022 Hyper-V TSC_FREQUENCY|40000023 Hyper-V APIC_FREQUENCY|40000070 Hyper-V EOI|40000071 Hyper-V ICR|40000072 Hyper-V TPR|40000073 Hyper-V VP_ASSIST_PAGE|40000080 Hyper-V SCONTROL|40000081 Hyper-V SVERSION|40000082 Hyper-V SIEFP|40000083 Hyper-V SIMP|40000084 Hyper-V EOM|40000090+1*16 Hyper-V SINT#|400000b0+2*4 Hyper-V STIMER#_CONFIG|400000b1+2*4 Hyper-V STIMER#_COUNT|40000100+1*5 Hyper-V CRASH_P#|40000105 Hyper-V CRASH_CTL|4b564d00 KVM WALL_CLOCK_NEW|4b564d01 KVM SYSTEM_TIME_NEW|4b564d02 KVM ASYNC_PF_EN|4b564d03 KVM STEAL_TIME|4b564d04 KVM PV_EOI_EN|4b564d05 KVM POLL_CONTROL|4b564d06 KVM ASYNC_PF_INT|4b564d07 KVM ASYNC_PF_ACK|c0000080 EFER|c0000081 STAR|c0000082 LSTAR (system call entry)|c0000083 CSTAR|c0000084 SFMASK|c0000100 FS_BASE|c0000101 GS_BASE|c0000102 KERNEL_GS_BASE|c0000103 TSC_AUX|c0000104 TSC_RATIO (AMD)|c0010000+1*4 AMD PERFEVTSEL#|c0010004+1*4 AMD PERFCTR#|c0010010 AMD SYSCFG|c0010015 AMD HWCR|c0010016 AMD IORR_BASE0|c001001a AMD TOP_MEM|c001001d AMD TOP_MEM2|c001001f AMD NB_CFG|c0010020 AMD PATCH_LOADER|c0010055 AMD INTERRUPT_PENDING|c0010058 AMD MMIO_CONF_BASE|c0010061 AMD PSTATE_CUR_LIMIT|c0010062 AMD PSTATE_CTL|c0010063 AMD PSTATE_STATUS|c0010064+1*8 AMD PSTATE_DEF#|c0010111 AMD SMM_BASE|c0010112 AMD SMM_ADDR|c0010113 AMD SMM_MASK|c0010114 AMD VM_CR|c0010115 AMD IGNNE|c0010116 AMD SMM_CTL|c0010117 AMD VM_HSAVE_PA|c0010118 AMD SVM_KEY|c0010130 AMD SEV_ES_GHCB|c0010131 AMD SEV_STATUS|c0010140 AMD OSVW_ID_LENGTH|c0010141 AMD OSVW_STATUS|c0010200+2*6 AMD PERFEVTSEL# (extended)|c0010201+2*6 AMD PERFCTR# (extended)|c0010299 AMD RAPL_POWER_UNIT|c001029a AMD CORE_ENERGY_STATUS|c001029b AMD PKG_ENERGY_STATUS|c0011004 AMD CPUID_FEATURES|c0011005 AMD CPUID_EXT_FEATURES|c0011020 AMD LS_CFG|c0011021 AMD IC_CFG|c0011022 AMD DC_CFG|c0011023 AMD BU_CFG / TW_CFG|c0011029 AMD DE_CFG|c001102a AMD BU_CFG2|c0011030 AMD IBS_FETCH_CTL|c0011033 AMD IBS_OP_CTL|11 CESR (P5)|12 CTR0 (P5)|13 CTR1 (P5)|2b EBC_SOFT_POWERON|2c EBC_FREQUENCY_ID|2f BARRIER|39 SOCKET_ID|40+1*8 LASTBRANCH_#_FROM_IP (Core)|53 THREAD_ID_INFO|60+1*8 LASTBRANCH_#_TO_IP (Core)|7a FEATURE_ACTIVATION|7b MCU_ENUMERATION|7c MCU_STATUS|80 TRACE_HUB_STH_ACPIBAR_BASE|82 FZM_RANGE_INDEX|83 FZM_DOMAIN_CONFIG|84 FZM_RANGE_STARTADDR|85 FZM_RANGE_ENDADDR|86 FZM_RANGE_WRITESTATUS|87 MKTME_KEYID_PARTITIONING|88+1*3 BBL_CR_D#|8c+1*6 SGXLEPUBKEYHASH#|98 SEAM_WBINVDP|99 SEAM_WBNOINVDP|9a SEAM_INTR_PENDING|a0 SMRR_PHYSBASE (Core)|a1 SMRR_PHYSMASK (Core)|a5 FIT_BIOS_ERROR|a7 BIOS_DEBUG|bc MISC_PACKAGE_CTLS|bd XAPIC_DISABLE_STATUS|cf CORE_CAPABILITIES|e4 PMG_IO_CAPTURE_BASE|ed RAR_CONTROL|ee RAR_ACTION_VECTOR_BASE|ef RAR_PAYLOAD_TABLE_BASE|f0 RAR_INFO|'
  + '105 ARRAY_BIST|10f TSX_FORCE_ABORT|116 BBL_CR_ADDR|118 BBL_CR_DECC|119 BBL_CR_CTL|11a BBL_CR_TRIG|11b BBL_CR_BUSY|151 BIOS_DONE|17d SMM_MCA_CAP|17f ERROR_CONTROL|195 OVERCLOCKING_STATUS|19d THERM2_CTL|1a1 PLATFORM_BRV|1ac TURBO_RATIO_LIMIT3|1ae TURBO_RATIO_LIMIT1|1af TURBO_RATIO_LIMIT2|1cc+1*4 FRED_RSP#|1d0 FRED_STKLVLS|1d1 FRED_SSP1|1d2 FRED_SSP2|1d3 FRED_SSP3|1d4 FRED_CONFIG|1d7 LER_FROM_LIP|1d8 LER_TO_LIP|1da LASTBRANCH_TOS|1dd LER_FROM_IP|1de LER_TO_IP|1e0 LER_INFO|1f1 CRASHLOG_CONTROL|1f4 PRMRR_PHYS_BASE|1f5 PRMRR_PHYS_MASK|1f9 CPU_DCA_CAP|1fa DCA_0_CAP|1fb PRMRR_VALID_CONFIG|'
  + '2a0+1*8 PRMRR_BASE_#|2b8 COPY_SBFT_HASHES|2b9 SBFT_HASHES_STATUS|2ba AUTHENTICATE_AND_COPY_SBFT_CHUNK|2bb SBFT_CHUNKS_AUTHENTICATION_STATUS|2bc ACTIVATE_SBFT|2bd SBFT_STATUS|2be SBFT_MODULE_ID|2bf SBFTAF_LAST_WP|2c2 COPY_SCAN_HASHES|2c3 SCAN_HASHES_STATUS|2c4 AUTHENTICATE_AND_COPY_CHUNK|2c5 CHUNKS_AUTHENTICATION_STATUS|2c6 ACTIVATE_SCAN|2c7 SCAN_STATUS|2c8 SCAN_MODULE_ID|2c9 LAST_SAF_WP|2d6 TRIGGER_PERIODIC_MEM_BIST|2d7 PERIODIC_MEM_BIST_STATUS|2d9 INTEGRITY_CAPABILITIES|2dc INTEGRITY_STATUS|2f4 UNCORE_PRMRR_PHYS_BASE1|2f5 UNCORE_PRMRR_PHYS_MASK1|300 SGXOWNEREPOCH0|301 SGXOWNEREPOCH1|302 BIOS_SE_SVN|329 PERF_METRICS|350 BR_DETECT_CTRL|351 BR_DETECT_STATUS|392 PERF_GLOBAL_INUSE|3e0+1*4 OMR_#|3f2 PEBS_DATA_CFG|3f4 PEBS_BASE|3f5 PEBS_INDEX|3f7 PEBS_FRONTEND|3f8 PKG_C3_RESIDENCY|3f9 PKG_C6_RESIDENCY|3fa PKG_C7_RESIDENCY|3fc CORE_C3_RESIDENCY|3fd CORE_C6_RESIDENCY|3fe CORE_C7_RESIDENCY|'
  + '493 VMX_EXIT_CTLS2|4c1+1*10 A_PMC#|4d0 MCG_EXT_CTL|4e0 SMM_FEATURE_CONTROL|4e2 SMM_DELAYED|4e3 SMM_BLOCKED|4f0 SAF_CTRL|4f8 SBFT_CTRL|540 THREAD_UARCH_CTL|541 CORE_UARCH_CTL|580+2*4 RTIT_ADDR#_A|581+2*4 RTIT_ADDR#_B|60a PKGC3_IRTL|60b PKGC6_IRTL|60c PKGC7_IRTL|60d PKG_C2_RESIDENCY|612 PACKAGE_ENERGY_TIME_STATUS|613 PKG_PERF_STATUS|61b DRAM_PERF_STATUS|61c DRAM_POWER_INFO|61e PCIE_PLL_RATIO|620 UNCORE_RATIO_LIMIT|621 UNCORE_PERF_STATUS|630 PKG_C8_RESIDENCY|631 PKG_C9_RESIDENCY|632 PKG_C10_RESIDENCY|633 PKGC8_IRTL|634 PKGC9_IRTL|635 PKGC10_IRTL|63a PP0_POLICY|63b PP0_PERF_STATUS|640 PP1_POWER_LIMIT|642 PP1_POLICY|648 CONFIG_TDP_NOMINAL|649 CONFIG_TDP_LEVEL1|64a CONFIG_TDP_LEVEL2|64b CONFIG_TDP_CONTROL|64c TURBO_ACTIVATION_RATIO|64d PLATFORM_ENERGY_STATUS|64e PPERF|64f CORE_PERF_LIMIT_REASONS|650 SECONDARY_TURBO_RATIO_LIMIT|651 SECONDARY_TURBO_RATIO_LIMIT_CORES|652 PKG_HDC_CONFIG|653 CORE_HDC_RESIDENCY|655 PKG_HDC_SHALLOW_RESIDENCY|656 PKG_HDC_DEEP_RESIDENCY|657 FAST_UNCORE_MSRS_CTL|658 WEIGHTED_CORE_C0|659 ANY_CORE_C0|65a ANY_GFXE_C0|65b CORE_GFXE_OVERLAP_C0|65c PLATFORM_POWER_LIMIT|65e FAST_UNCORE_MSRS_STATUS|65f FAST_UNCORE_MSRS_CAPABILITY|660 CORE_C1_RESIDENCY|664 MC6_RESIDENCY|665 PLATFORM_POWER_INFO|666 PLATFORM_RAPL_SOCKET_PERF_STATUS|668 CC6_DEMOTION_POLICY_CONFIG|669 MC6_DEMOTION_POLICY_CONFIG|680+1*32 LASTBRANCH_#_FROM_IP|6b0 GRAPHICS_PERF_LIMIT_REASONS|6b1 RING_PERF_LIMIT_REASONS|6c0+1*32 LASTBRANCH_#_TO_IP|'
  + '773 HWP_INTERRUPT|775 PECI_HWP_REQUEST_INFO|776 HWP_CTL|7a3 MCU_EXT_SERVICE|7a4 MCU_ROLLBACK_MIN_ID|7a5 MCU_STAGING_MBOX_ADDR|7b0+1*16 ROLLBACK_SIGN_ID_#|983 TME_EXCLUDE_MASK|984 TME_EXCLUDE_BASE|985 UINTR_RR|986 UINTR_HANDLER|987 UINTR_STACKADJUST|988 UINTR_MISC|989 UINTR_PD|98a UINTR_TT|990 COPY_STATUS|991 IWKEYBACKUP_STATUS|9fb TME_CLEAR_SAVED_KEY|9ff CORE_MKTME_ACTIVATE|c82 L2_QOS_CFG|c83 L3_IO_QOS_CFG|c84 MBA_CFG|c88 RESOURCE_PRIORITY|c89 RESOURCE_PRIORITY_PKG|c90+1*16 L3_QOS_MASK_#|ca0 RMID_SNC_CONFIG|d10+1*32 L2_QOS_MASK_#|d50+1*15 L2_QOS_EXT_BW_THRTL_#|d90 BNDCFGS|d91 COPY_LOCAL_TO_PLATFORM|d92 COPY_PLATFORM_TO_LOCAL|d93 PASID|db0 PKG_HDC_CTL|db1 PM_CTL1|db2 THREAD_STALL|dc0+1*32 LBR_INFO_#|e00+1*2 QOS_CORE_BW_THRTL_#|1200+1*32 LBR_#_INFO|1309+1*7 RELOAD_FIXED_CTR#|1328 SNOOP_RSP_0|1329 SNOOP_RSP_1|1400 SEAMRR_BASE|1401 SEAMRR_MASK|1406 MCU_CONTROL|14c1+1*10 RELOAD_PMC#|14ce LBR_CTL|14cf LBR_DEPTH|1500+1*32 LBR_#_FROM_IP|1600+1*32 LBR_#_TO_IP|17d0 HW_FEEDBACK_PTR|17d1 HW_FEEDBACK_CONFIG|17d2 THREAD_FEEDBACK_CHAR|17d4 HW_FEEDBACK_THREAD_CONFIG|17da HRESET_ENABLE|1878 WORK_CONSERVING_CLOS|1900+4*10 PMC_GP#_CTR|1901+4*10 PMC_GP#_CFG_A|1902+4*10 PMC_GP#_CFG_B|1903+4*10 PMC_GP#_CFG_C|1980+4*7 PMC_FX#_CTR|1982+4*7 PMC_FX#_CFG_B|1983+4*7 PMC_FX#_CFG_C|1a8e STLB_FILL_TRANSLATION|1a8f STLB_QOS_INFO|1b01 UARCH_MISC_CTL|'
  + '40000004 Hyper-V CPU_MGMT_VERSION|40000040 Hyper-V NPIEP_CONFIG|40000085 Hyper-V SIRB|400000c1 Hyper-V PERF_FEEDBACK_TRIGGER|400000c2 Hyper-V GUEST_SCHEDULER_EVENT|400000e0 Hyper-V STATS_PARTITION_RETAIL_PAGE|400000e1 Hyper-V STATS_PARTITION_INTERNAL_PAGE|400000e2 Hyper-V STATS_VP_RETAIL_PAGE|400000e3 Hyper-V STATS_VP_INTERNAL_PAGE|400000f0 Hyper-V GUEST_IDLE|400000f1 Hyper-V SYNTH_DEBUG_CONTROL|400000f2 Hyper-V SYNTH_DEBUG_STATUS|400000f3 Hyper-V SYNTH_DEBUG_SEND_BUFFER|400000f4 Hyper-V SYNTH_DEBUG_RECEIVE_BUFFER|400000f5 Hyper-V SYNTH_DEBUG_PENDING_BUFFER|400000ff Hyper-V DEBUG_DEVICE_OPTIONS|40000106 Hyper-V REENLIGHTENMENT_CONTROL|40000107 Hyper-V TSC_EMULATION_CONTROL|40000108 Hyper-V TSC_EMULATION_STATUS|40000110 Hyper-V WATCHDOG_CONFIG|40000111 Hyper-V WATCHDOG_COUNT|40000112 Hyper-V WATCHDOG_STATUS|40000114 Hyper-V STIME_UNHALTED_TIMER_CONFIG|40000115 Hyper-V STIME_UNHALTED_TIMER_COUNT|40000116 Hyper-V MEMORY_ZEROING_CONTROL|40000118 Hyper-V TSC_INVARIANT_CONTROL|40000200 Hyper-V BELOW_1MB_PAGE|40001002 Hyper-V NESTED_VP_INDEX|40001080 Hyper-V NESTED_SCONTROL|40001081 Hyper-V NESTED_SVERSION|40001082 Hyper-V NESTED_SIEFP|40001083 Hyper-V NESTED_SIMP|40001084 Hyper-V NESTED_EOM|40001085 Hyper-V NESTED_SIRB|40001090+1*16 Hyper-V NESTED_SINT#|'
  + 'c000010e AMD LBR_SELECT|c000010f AMD DBG_EXTN_CFG|c0000200+1*16 AMD MBA_BW_#|c0000280+1*16 AMD SMBA_BW_#|c0000300 AMD PERF_CNTR_GLOBAL_STATUS|c0000301 AMD PERF_CNTR_GLOBAL_CTL|c0000302 AMD PERF_CNTR_GLOBAL_STATUS_CLR|c0000303 AMD PERF_CNTR_GLOBAL_STATUS_SET|c00003fd AMD L3_QOS_ABMC_CFG|c00003ff AMD L3_QOS_EXT_CFG|c0000400 AMD EVT_CFG_BASE|c0000500 AMD WORKLOAD_CLASS_CONFIG|c0000501 AMD WORKLOAD_CLASS_ID|c0000502 AMD WORKLOAD_HRST|c0010044+1*6 AMD MC#_MASK|c001011b AMD AVIC_DOORBELL|c001011e AMD VM_PAGE_FLUSH|c001011f AMD VIRT_SPEC_CTRL|c0010132 AMD RMP_BASE|c0010133 AMD RMP_END|c0010134 AMD GUEST_TSC_FREQ|c0010136 AMD RMP_CFG|c0010138 AMD SECURE_AVIC_CONTROL|c0010139 AMD RMPOPT_BASE|c00102b0 AMD CPPC_CAP1|c00102b1 AMD CPPC_ENABLE|c00102b2 AMD CPPC_CAP2|c00102b3 AMD CPPC_REQ|c00102b4 AMD CPPC_STATUS|c00102b5 AMD CPPC_REQ2|c00102f0 AMD PPIN_CTL|c00102f1 AMD PPIN|c0010300 AMD SAMP_BR_FROM|c0011002 AMD CPUID_FN_7|c001100c AMD NODE_ID|c0011028 AMD FP_CFG|c001102c AMD EX_CFG|c001102e AMD BP_CFG|c0011031 AMD IBSFETCHLINAD|c0011032 AMD IBSFETCHPHYSAD|c0011034 AMD IBSOPRIP|c0011035 AMD IBSOPDATA|c0011036 AMD IBSOPDATA2|c0011037 AMD IBSOPDATA3|c0011038 AMD IBSDCLINAD|c0011039 AMD IBSDCPHYSAD|c001103a AMD IBSCTL|c001103b AMD IBSBRTARGET|c001103c AMD ICIBSEXTDCTL|c001103d AMD IBSOPDATA4|c001103e AMD IBSOPCTL2|c001103f AMD IBSFETCHCTL2|c00110e3 AMD speculation control (Zen 2)|'
  // Pentium 4
  + '180 MCG_RAX|181 MCG_RBX|182 MCG_RCX|183 MCG_RDX|184 MCG_RSI|185 MCG_RDI|190 MCG_R8|191 MCG_R9|192 MCG_R10|193 MCG_R11|196 MCG_R14|197 MCG_R15|303 BPU_COUNTER3|304+1*4 MS_COUNTER#|308 FLAME_COUNTER0|310 IQ_COUNTER4|311 IQ_COUNTER5|360+1*4 BPU_CCCR#|364+1*4 MS_CCCR#|368+1*4 FLAME_CCCR#|36c+1*6 IQ_CCCR#|3a0+1*2 BSU_ESCR#|3a2+1*2 FSB_ESCR#|3a4+1*2 FIRM_ESCR#|3a6+1*2 FLAME_ESCR#|3a8+1*2 DAC_ESCR#|3aa+1*2 MOB_ESCR#|3ac+1*2 PMH_ESCR#|3ae+1*2 SAAT_ESCR#|3b0+1*2 U2L_ESCR#|3b2+1*2 BPU_ESCR#|3b4+1*2 IS_ESCR#|3b6+1*2 ITLB_ESCR#|3b8+1*2 CRU_ESCR#|3ba+1*2 IQ_ESCR#|3bc+1*2 RAT_ESCR#|3be SSU_ESCR0|3c0+1*2 MS_ESCR#|3c2+1*2 TBPU_ESCR#|3c4+1*2 TC_ESCR#|3c8+1*2 IX_ESCR#|3ca+1*2 ALF_ESCR#|3cc CRU_ESCR2|3cd CRU_ESCR3|3f0 TC_PRECISE_EVENT|354 BR_DETECT_COUNTER_CONFIG_0|39c PEBS_NUM_ALT|3ff CORE_C6_RESIDENCY (Xeon Phi)|662 CORE_C3_RESIDENCY|66e PKG_POWER_INFO (Atom)');
/** Counters outside the cores: the same numbers mean different units from one Xeon to the next. */
const UNCORE: [number, number][] = [[0x393, 0x396], [0x700, 0x749], [0xc00, 0xc7f], [0xca1, 0xcfb], [0xd00, 0xd0f], [0xd30, 0xd4f], [0xd60, 0xd84], [0xd94, 0xd9b], [0xda1, 0xda4], [0xdb3, 0xdbb], [0xde0, 0xdfb], [0xe02, 0xfdb], [0x2000, 0x204b], [0x2fd0, 0x2ff2]];
export const msrName = (n: number) => MSR().get(n) ?? (UNCORE.some(([a, b]) => n >= a && n <= b) ? 'uncore counter (varies by model)' : undefined);
const CPUID = lazy('0 vendor and highest leaf|1 family, model and features|2 cache and TLB descriptors|3 serial number|4 cache topology|5 MONITOR/MWAIT|6 thermal and power|7 extended features|9 direct cache access|a performance counters|b processor topology|d XSAVE state|f resource monitoring|10 resource allocation|12 SGX|14 Processor Trace|15 TSC frequency|16 processor frequency|17 system on chip|18 TLB parameters|19 Key Locker|1a hybrid core type|1b PCONFIG|1c last branch records|1d AMX tiles|1e AMX multiplier|1f processor topology (version 2)|20 history reset|21 TDX guest (“IntelTDX”)|23 performance monitoring (extended)|24 AVX10|40000000 hypervisor vendor|40000001 hypervisor interface|40000002 Hyper-V version|40000003 Hyper-V features|40000004 Hyper-V recommendations|40000005 Hyper-V limits|40000006 Hyper-V hardware features|40000007 Hyper-V processor management|40000008 Hyper-V shared virtual memory|40000009 Hyper-V features for a nested hypervisor|4000000a Hyper-V nested virtualization|4000000c Hyper-V isolation configuration|40000010 VMware timing|40000080 Hyper-V virtualization stack vendor|40000081 Hyper-V virtualization stack interface|40000082 Hyper-V virtualization stack properties|80000000 highest extended leaf|80000001 extended features (NX, LM, SVM)|80000002 brand string 1|80000003 brand string 2|80000004 brand string 3|80000005 L1 cache (AMD)|80000006 L2 cache|80000007 power management (invariant TSC)|80000008 address sizes|8000000a SVM features|80000019 TLB 1 GiB pages|8000001a performance optimization|8000001b IBS|8000001c LWP|8000001d cache topology (AMD)|8000001e extended APIC identifier|8000001f memory encryption (SME, SEV)|80000020 resource allocation (AMD)|80000021 extended features 2 (AMD)|80000022 performance monitoring (AMD)|80000023 memory encryption with several keys (AMD)|80000025 reverse map table segments (AMD)|80000026 processor topology (AMD)|80000027 heterogeneous workload classes (AMD)');
export const cpuidName = (n: number) => CPUID().get(n);
const VMCS = lazy('0 VPID|2 POSTED_INTR_NOTIFICATION_VECTOR|4 EPTP_INDEX|6 HLAT_PREFIX_SIZE|8 LAST_PID_POINTER_INDEX|800 GUEST_ES_SELECTOR|802 GUEST_CS_SELECTOR|804 GUEST_SS_SELECTOR|806 GUEST_DS_SELECTOR|808 GUEST_FS_SELECTOR|80a GUEST_GS_SELECTOR|80c GUEST_LDTR_SELECTOR|80e GUEST_TR_SELECTOR|810 GUEST_INTERRUPT_STATUS|812 PML_INDEX|814 GUEST_UINV|c00 HOST_ES_SELECTOR|c02 HOST_CS_SELECTOR|c04 HOST_SS_SELECTOR|c06 HOST_DS_SELECTOR|c08 HOST_FS_SELECTOR|c0a HOST_GS_SELECTOR|c0c HOST_TR_SELECTOR|2000 IO_BITMAP_A|2002 IO_BITMAP_B|2004 MSR_BITMAP|2006 EXIT_MSR_STORE_ADDR|2008 EXIT_MSR_LOAD_ADDR|200a ENTRY_MSR_LOAD_ADDR|200c EXECUTIVE_VMCS_POINTER|200e PML_ADDRESS|2010 TSC_OFFSET|2012 VIRTUAL_APIC_PAGE_ADDR|2014 APIC_ACCESS_ADDR|2016 POSTED_INTR_DESC_ADDR|2018 VMFUNC_CONTROL|201a EPT_POINTER|201c EOI_EXIT_BITMAP0|201e EOI_EXIT_BITMAP1|2020 EOI_EXIT_BITMAP2|2022 EOI_EXIT_BITMAP3|2024 EPTP_LIST_ADDRESS|2026 VMREAD_BITMAP|2028 VMWRITE_BITMAP|202a VIRT_EXCEPTION_INFO|202c XSS_EXIT_BITMAP|202e ENCLS_EXITING_BITMAP|2030 SPPT_POINTER|2032 TSC_MULTIPLIER|2034 PROC_BASED_CTLS3|2036 ENCLV_EXITING_BITMAP|2038 LOW_PASID_DIRECTORY|203a HIGH_PASID_DIRECTORY|203c SHARED_EPT_POINTER|203e PCONFIG_EXITING_BITMAP|2040 HLAT_POINTER|2042 PID_POINTER_TABLE|2044 EXIT_CTLS2|204a SPEC_CTRL_MASK|204c SPEC_CTRL_SHADOW|2400 GUEST_PHYSICAL_ADDRESS|2402 EXIT_MSR_DATA|2800 VMCS_LINK_POINTER|2802 GUEST_IA32_DEBUGCTL|2804 GUEST_IA32_PAT|2806 GUEST_IA32_EFER|2808 GUEST_IA32_PERF_GLOBAL_CTRL|280a GUEST_PDPTR0|280c GUEST_PDPTR1|280e GUEST_PDPTR2|2810 GUEST_PDPTR3|2812 GUEST_BNDCFGS|2814 GUEST_IA32_RTIT_CTL|2816 GUEST_IA32_LBR_CTL|2818 GUEST_IA32_PKRS|2c00 HOST_IA32_PAT|2c02 HOST_IA32_EFER|2c04 HOST_IA32_PERF_GLOBAL_CTRL|2c06 HOST_IA32_PKRS|4000 PIN_BASED_CTLS|4002 PROC_BASED_CTLS|4004 EXCEPTION_BITMAP|4006 PAGE_FAULT_ERROR_CODE_MASK|4008 PAGE_FAULT_ERROR_CODE_MATCH|400a CR3_TARGET_COUNT|400c EXIT_CTLS|400e EXIT_MSR_STORE_COUNT|4010 EXIT_MSR_LOAD_COUNT|4012 ENTRY_CTLS|4014 ENTRY_MSR_LOAD_COUNT|4016 ENTRY_INTR_INFO|4018 ENTRY_EXCEPTION_ERROR_CODE|401a ENTRY_INSTRUCTION_LEN|401c TPR_THRESHOLD|401e PROC_BASED_CTLS2|4020 PLE_GAP|4022 PLE_WINDOW|4024 INSTRUCTION_TIMEOUT_CONTROL|4400 VM_INSTRUCTION_ERROR|4402 EXIT_REASON|4404 EXIT_INTR_INFO|4406 EXIT_INTR_ERROR_CODE|4408 IDT_VECTORING_INFO|440a IDT_VECTORING_ERROR_CODE|440c EXIT_INSTRUCTION_LEN|440e EXIT_INSTRUCTION_INFO|4800 GUEST_ES_LIMIT|4802 GUEST_CS_LIMIT|4804 GUEST_SS_LIMIT|4806 GUEST_DS_LIMIT|4808 GUEST_FS_LIMIT|480a GUEST_GS_LIMIT|480c GUEST_LDTR_LIMIT|480e GUEST_TR_LIMIT|4810 GUEST_GDTR_LIMIT|4812 GUEST_IDTR_LIMIT|4814 GUEST_ES_AR|4816 GUEST_CS_AR|4818 GUEST_SS_AR|481a GUEST_DS_AR|481c GUEST_FS_AR|481e GUEST_GS_AR|4820 GUEST_LDTR_AR|4822 GUEST_TR_AR|4824 GUEST_INTERRUPTIBILITY|4826 GUEST_ACTIVITY_STATE|4828 GUEST_SMBASE|482a GUEST_SYSENTER_CS|482e PREEMPTION_TIMER_VALUE|4c00 HOST_SYSENTER_CS|6000 CR0_GUEST_HOST_MASK|6002 CR4_GUEST_HOST_MASK|6004 CR0_READ_SHADOW|6006 CR4_READ_SHADOW|6008 CR3_TARGET_VALUE0|600a CR3_TARGET_VALUE1|600c CR3_TARGET_VALUE2|600e CR3_TARGET_VALUE3|6400 EXIT_QUALIFICATION|6402 IO_RCX|6404 IO_RSI|6406 IO_RDI|6408 IO_RIP|640a GUEST_LINEAR_ADDRESS|6800 GUEST_CR0|6802 GUEST_CR3|6804 GUEST_CR4|6806 GUEST_ES_BASE|6808 GUEST_CS_BASE|680a GUEST_SS_BASE|680c GUEST_DS_BASE|680e GUEST_FS_BASE|6810 GUEST_GS_BASE|6812 GUEST_LDTR_BASE|6814 GUEST_TR_BASE|6816 GUEST_GDTR_BASE|6818 GUEST_IDTR_BASE|681a GUEST_DR7|681c GUEST_RSP|681e GUEST_RIP|6820 GUEST_RFLAGS|6822 GUEST_PENDING_DBG_EXCEPTIONS|6824 GUEST_SYSENTER_ESP|6826 GUEST_SYSENTER_EIP|6828 GUEST_S_CET|682a GUEST_SSP|682c GUEST_INTR_SSP_TABLE|6c00 HOST_CR0|6c02 HOST_CR3|6c04 HOST_CR4|6c06 HOST_FS_BASE|6c08 HOST_GS_BASE|6c0a HOST_TR_BASE|6c0c HOST_GDTR_BASE|6c0e HOST_IDTR_BASE|6c10 HOST_SYSENTER_ESP|6c12 HOST_SYSENTER_EIP|6c14 HOST_RSP|6c16 HOST_RIP|6c18 HOST_S_CET|6c1a HOST_SSP|6c1c HOST_INTR_SSP_TABLE');
/** Odd numbers are the high half of 64-bit fields. */
export const vmcsName = (n: number) => VMCS().get(n) ?? (n & 1 && VMCS().has(n - 1) ? `${VMCS().get(n - 1)} (high half)` : undefined);
/** SGX leaf functions (EAX). */
export const SGX: Record<string, string[]> = {
  ENCLS: ['ECREATE', 'EADD', 'EINIT', 'EREMOVE', 'EDBGRD', 'EDBGWR', 'EEXTEND', 'ELDB', 'ELDU', 'EBLOCK', 'EPA', 'EWB', 'ETRACK', 'EAUG', 'EMODPR', 'EMODT'],
  ENCLU: ['EREPORT', 'EGETKEY', 'EENTER', 'ERESUME', 'EEXIT', 'EACCEPT', 'EMODPE', 'EACCEPTCOPY'],
};

// ───── ARM: coprocessors 14 and 15 ─────
/** “op1 CRn CRm op2” → name. */
const CP = new Map(('0 0 0 0 MIDR|0 0 0 1 CTR|0 0 0 2 TCMTR|0 0 0 3 TLBTR|0 0 0 4 MPUIR|0 0 0 5 MPIDR|0 0 0 6 REVIDR|0 0 1 0 ID_PFR0|0 0 1 1 ID_PFR1|0 0 1 2 ID_DFR0|0 0 1 3 ID_AFR0|0 0 1 4 ID_MMFR0|0 0 1 5 ID_MMFR1|0 0 1 6 ID_MMFR2|0 0 1 7 ID_MMFR3|0 0 2 0 ID_ISAR0|0 0 2 1 ID_ISAR1|0 0 2 2 ID_ISAR2|0 0 2 3 ID_ISAR3|0 0 2 4 ID_ISAR4|0 0 2 5 ID_ISAR5|1 0 0 0 CCSIDR|1 0 0 1 CLIDR|1 0 0 7 AIDR|2 0 0 0 CSSELR|4 0 0 0 VPIDR|4 0 0 5 VMPIDR|0 1 0 0 SCTLR|0 1 0 1 ACTLR|0 1 0 2 CPACR|0 1 1 0 SCR|0 1 1 1 SDER|0 1 1 2 NSACR|0 1 3 1 SDCR|4 1 0 0 HSCTLR|4 1 0 1 HACTLR|4 1 1 0 HCR|4 1 1 1 HDCR|4 1 1 2 HCPTR|4 1 1 3 HSTR|0 2 0 0 TTBR0|0 2 0 1 TTBR1|0 2 0 2 TTBCR|4 2 0 2 HTCR|4 2 1 2 VTCR|0 3 0 0 DACR|0 5 0 0 DFSR|0 5 0 1 IFSR|0 5 1 0 ADFSR|0 5 1 1 AIFSR|4 5 2 0 HSR|0 6 0 0 DFAR|0 6 0 2 IFAR|0 6 1 0 DRBAR|0 6 1 2 DRSR|0 6 1 4 DRACR|0 6 2 0 RGNR|4 6 0 0 HDFAR|4 6 0 2 HIFAR|4 6 0 4 HPFAR|0 7 0 4 wait for interrupt|0 7 1 0 ICIALLUIS|0 7 1 6 BPIALLIS|0 7 4 0 PAR|0 7 5 0 ICIALLU|0 7 5 1 ICIMVAU|0 7 5 4 instruction barrier|0 7 5 6 BPIALL|0 7 5 7 BPIMVA|0 7 6 0 invalidate data cache|0 7 6 1 DCIMVAC|0 7 6 2 DCISW|0 7 7 0 invalidate both caches|0 7 8 0 ATS1CPR|0 7 8 1 ATS1CPW|0 7 8 2 ATS1CUR|0 7 8 3 ATS1CUW|0 7 10 0 clean data cache|0 7 10 1 DCCMVAC|0 7 10 2 DCCSW|0 7 10 3 test and clean data cache|0 7 10 4 data synchronization barrier|0 7 10 5 data memory barrier|0 7 11 1 DCCMVAU|0 7 14 0 clean and invalidate data cache|0 7 14 1 DCCIMVAC|0 7 14 2 DCCISW|0 7 14 3 test, clean and invalidate data cache|0 8 3 0 TLBIALLIS|0 8 3 1 TLBIMVAIS|0 8 3 2 TLBIASIDIS|0 8 3 3 TLBIMVAAIS|0 8 5 0 ITLBIALL|0 8 5 1 ITLBIMVA|0 8 6 0 DTLBIALL|0 8 6 1 DTLBIMVA|0 8 7 0 TLBIALL|0 8 7 1 TLBIMVA|0 8 7 2 TLBIASID|0 8 7 3 TLBIMVAA|4 8 7 0 TLBIALLH|4 8 7 4 TLBIALLNSNH|0 9 1 0 DTCMRR|0 9 1 1 ITCMRR|1 9 0 2 L2CTLR|1 9 0 3 L2ECTLR|0 9 12 0 PMCR|0 9 12 1 PMCNTENSET|0 9 12 2 PMCNTENCLR|0 9 12 3 PMOVSR|0 9 12 4 PMSWINC|0 9 12 5 PMSELR|0 9 12 6 PMCEID0|0 9 13 0 PMCCNTR|0 9 13 1 PMXEVTYPER|0 9 13 2 PMXEVCNTR|0 9 14 0 PMUSERENR|0 9 14 1 PMINTENSET|0 9 14 2 PMINTENCLR|0 10 0 0 DTLB lockdown|0 10 2 0 PRRR/MAIR0|0 10 2 1 NMRR/MAIR1|4 10 2 0 HMAIR0|4 10 2 1 HMAIR1|0 12 0 0 VBAR|0 12 0 1 MVBAR|0 12 0 2 RMR|0 12 1 0 ISR|4 12 0 0 HVBAR|0 12 8 0 ICC_IAR0|0 12 12 0 ICC_IAR1|0 12 12 1 ICC_EOIR1|0 12 12 5 ICC_SRE|0 12 12 7 ICC_IGRPEN1|0 4 6 0 ICC_PMR|0 13 0 0 FCSEIDR|0 13 0 1 CONTEXTIDR|0 13 0 2 TPIDRURW|0 13 0 3 TPIDRURO|0 13 0 4 TPIDRPRW|4 13 0 2 HTPIDR|0 14 0 0 CNTFRQ|0 14 1 0 CNTKCTL|0 14 2 0 CNTP_TVAL|0 14 2 1 CNTP_CTL|0 14 3 0 CNTV_TVAL|0 14 3 1 CNTV_CTL|4 14 1 0 CNTHCTL|4 14 2 0 CNTHP_TVAL|4 14 2 1 CNTHP_CTL|1 15 0 0 L2ACTLR/CPUACTLR|4 15 0 0 CBAR').split('|').map((x) => { const m = /^(\d+ \d+ \d+ \d+) (.+)$/.exec(x)!; return [m[1], m[2]] as [string, string]; }));
/** 64-bit registers (mrrc, mcrr): “op1 CRm”. */
const CP64: Record<string, string> = { '0 2': 'TTBR0', '1 2': 'TTBR1', '4 2': 'HTTBR', '6 2': 'VTTBR', '0 7': 'PAR', '0 9': 'PMCCNTR', '0 12': 'ICC_SGI1R', '0 14': 'CNTPCT', '1 14': 'CNTVCT', '2 14': 'CNTP_CVAL', '3 14': 'CNTV_CVAL', '4 14': 'CNTVOFF', '6 14': 'CNTHP_CVAL' };
export const cp15Name = (op1: number, crn: number, crm: number, op2: number) => CP.get(`${op1} ${crn} ${crm} ${op2}`);
export const cp15Name64 = (op1: number, crm: number) => CP64[`${op1} ${crm}`];

// ───── Other processors ─────
/** PowerPC special purpose registers (decimal numbers written in hexadecimal here). */
const SPR = lazy('1 XER|8 LR|9 CTR|12 DSISR|13 DAR|16 DEC|19 SDR1|1a SRR0|1b SRR1|30 PID (Book E)|3a CSRR0|3b CSRR1|3d DEAR|3e ESR|3f IVPR|100 USPRG0|10c TBL (read)|10d TBU (read)|110+1*8 SPRG#|11a EAR|11c TBL (write)|11d TBU (write)|11e PIR|11f PVR|130 DBSR|134 DBCR0|135 DBCR1|136 DBCR2|138 IAC1|139 IAC2|13c DAC1|13d DAC2|150 TSR|154 TCR|190+1*16 IVOR#|200 SPEFSCR|203 L1CFG0|204 L1CFG1|210 IBAT0U / IVOR32|211 IBAT0L / IVOR33|212 IBAT1U / IVOR34|213 IBAT1L / IVOR35|214 IBAT2U|215 IBAT2L|216 IBAT3U|217 IBAT3L|218 DBAT0U|219 DBAT0L|21a DBAT1U|21b DBAT1L|21c DBAT2U|21d DBAT2L|21e DBAT3U|21f DBAT3L|23a MCSRR0|23b MCSRR1|23c MCSR|23d MCAR|270+1*5 MAS#|276 MAS6|2b0 TLB0CFG|2b1 TLB1CFG|390+1*8 GQR#|398 HID2|399 WPAR|39a DMA_U|39b DMA_L|3b8 MMCR0|3b9 PMC1|3ba PMC2|3bc MMCR1|3bd PMC3|3be PMC4|3f0 HID0|3f1 HID1|3f2 IABR / L1CSR0|3f3 L1CSR1|3f4 MMUCSR0|3f5 DABR / BUCSR|3f7 MMUCFG|3f9 L2CR / L2CSR0|3fb ICTC|3fc THRM1|3fd THRM2|3fe THRM3|3ff SVR');
export const sprName = (n: number) => SPR().get(n);
const LOONG = lazy('0 CRMD|1 PRMD|2 EUEN|3 MISC|4 ECFG|5 ESTAT|6 ERA|7 BADV|8 BADI|c EENTRY|10 TLBIDX|11 TLBEHI|12 TLBELO0|13 TLBELO1|18 ASID|19 PGDL|1a PGDH|1b PGD|1c PWCL|1d PWCH|1e STLBPS|1f RVACFG|20 CPUID|21 PRCFG1|22 PRCFG2|23 PRCFG3|30+1*16 SAVE#|40 TID|41 TCFG|42 TVAL|43 CNTC|44 TICLR|60 LLBCTL|80 IMPCTL1|81 IMPCTL2|88 TLBRENTRY|89 TLBRBADV|8a TLBRERA|8b TLBRSAVE|8c TLBRELO0|8d TLBRELO1|8e TLBREHI|8f TLBRPRMD|90 MERRCTL|91 MERRINFO1|92 MERRINFO2|93 MERRENTRY|94 MERRERA|95 MERRSAVE|98 CTAG|180+1*4 DMW#|200+2*4 PMCFG#|201+2*4 PMCNT#|300 MWPC|301 MWPS|380 FWPC|381 FWPS|500 DBG|501 DERA|502 DSAVE');
export const loongCsr = (n: number) => LOONG().get(n);
// ───── RISC-V ─────
/** Control and status registers of the privileged specification and its extensions (interrupt controllers, non-maskable interrupts, debug); the user-level interrupts and base-and-bound registers of its drafts, which older cores have. */
const CSR = lazy('0 ustatus|1 fflags|2 frm|3 fcsr|4 uie|5 utvec|8 vstart|9 vxsat|a vxrm|f vcsr|11 ssp|15 seed|17 jvt|40 uscratch|41 uepc|42 ucause|43 utval|44 uip|'
  + '100 sstatus|102 sedeleg|103 sideleg|104 sie|105 stvec|106 scounteren|107 stvt|10a senvcfg|10c+1*4 sstateen#|114 sieh|120 scountinhibit|140 sscratch|141 sepc|142 scause|143 stval|144 sip|145 snxti|146 sintstatus|147 sintthresh|148 sscratchcsw|149 sscratchcswl|14d stimecmp|150 siselect|151 sireg|152 sireg2|153 sireg3|154 siph|155 sireg4|156 sireg5|157 sireg6|15c stopei|15d stimecmph|180 satp|181 srmcfg|'
  + '200 vsstatus|204 vsie|205 vstvec|214 vsieh|240 vsscratch|241 vsepc|242 vscause|243 vstval|244 vsip|24d vstimecmp|250 vsiselect|251 vsireg|252 vsireg2|253 vsireg3|254 vsiph|255 vsireg4|256 vsireg5|257 vsireg6|25c vstopei|25d vstimecmph|280 vsatp|'
  + '300 mstatus|301 misa|302 medeleg|303 mideleg|304 mie|305 mtvec|306 mcounteren|307 mtvt|308 mvien|309 mvip|30a menvcfg|30c+1*4 mstateen#|310 mstatush|312 medelegh|313 midelegh|314 mieh|318 mvienh|319 mviph|31a menvcfgh|31c+1*4 mstateen#h|320 mcountinhibit|321 mcyclecfg|322 minstretcfg|323+1*29#3 mhpmevent#|340 mscratch|341 mepc|342 mcause|343 mtval|344 mip|345 mnxti|346 mintstatus|347 mintthresh|348 mscratchcsw|349 mscratchcswl|34a mtinst|34b mtval2|350 miselect|351 mireg|352 mireg2|353 mireg3|354 miph|355 mireg4|356 mireg5|357 mireg6|35c mtopei|380 mbase|381 mbound|382 mibase|383 mibound|384 mdbase|385 mdbound|3a0+1*16 pmpcfg#|3b0+1*64 pmpaddr#|'
  + '5a8 scontext|600 hstatus|602 hedeleg|603 hideleg|604 hie|605 htimedelta|606 hcounteren|607 hgeie|608 hvien|609 hvictl|60a henvcfg|60c+1*4 hstateen#|612 hedelegh|613 hidelegh|615 htimedeltah|618 hvienh|61a henvcfgh|61c+1*4 hstateen#h|643 htval|644 hip|645 hvip|646 hviprio1|647 hviprio2|64a htinst|655 hviph|656 hviprio1h|657 hviprio2h|680 hgatp|6a8 hcontext|'
  + '721 mcyclecfgh|722 minstretcfgh|723+1*29#3 mhpmevent#h|740 mnscratch|741 mnepc|742 mncause|744 mnstatus|747 mseccfg|757 mseccfgh|7a0 tselect|7a1 tdata1|7a2 tdata2|7a3 tdata3|7a4 tinfo|7a5 tcontrol|7a8 mcontext|7aa mscontext|7b0 dcsr|7b1 dpc|7b2 dscratch0|7b3 dscratch1|'
  + 'b00 mcycle|b02 minstret|b03+1*29#3 mhpmcounter#|b80 mcycleh|b82 minstreth|b83+1*29#3 mhpmcounter#h|c00 cycle|c01 time|c02 instret|c03+1*29#3 hpmcounter#|c20 vl|c21 vtype|c22 vlenb|c80 cycleh|c81 timeh|c82 instreth|c83+1*29#3 hpmcounter#h|da0 scountovf|db0 stopi|e12 hgeip|eb0 vstopi|f11 mvendorid|f12 marchid|f13 mimpid|f14 mhartid|f15 mconfigptr|fb0 mtopi|fb1 mintstatus');
/** Those a maker adds, by chip: the same number means something else in another core. */
const C3_CSR = lazy('7e0 mpcer|7e1 mpcmr|7e2 mpccr|803 cpu_gpio_oen|804 cpu_gpio_in|805 cpu_gpio_out'), CSR_OF: Record<string, () => Table> = {
  // Hazard3
  rp2350: lazy('bd0 pmpcfgm0|be0 meiea|be1 meipa|be2 meifa|be3 meipra|be4 meinext|be5 meicontext|bf0 msleep|bff dmdata0'),
  'esp32-c3': C3_CSR, 'esp32-c2': C3_CSR,
  // Nuclei Bumblebee
  gd32vf103: lazy('7c3 mnvec|7c4 msubm|7d0 mmisc_ctl|7d6 msavestatus|7d7 msaveepc1|7d8 msavecause1|7d9 msaveepc2|7da msavecause2|7eb pushmsubm|7ec mtvt2|7ed jalmnxti|7ee pushmcause|7ef pushmepc|810 wfe|811 sleepvalue|812 txevt'),
  // T-Head C906
  d1h: () => CSR_OF.thead(),
  // by maker: the cores of T-Head (XuanTie), Andes, Nuclei and WCH (QingKe)
  thead: lazy('5c0 sxstatus|5c1 shcr|5c2 scer2|5c3 scer|5c4 scounterinten|5c5 scounterof|5c6 shint|5c7 shint2|5c8 shpminhibit|5c9 shpmcr|5ca shpmsr|5cb shpmer|5cc sl2cpid|5cd sl2wp|5d0 sbeaddr|5e0 scycle|5e1+1*31#1 shpmcounter#|7c0 mxstatus|7c1 mhcr|7c2 mcor|7c3 mccr2|7c4 mcer2|7c5 mhint|7c6 mrmr|7c7 mrvbr|7c8 mcer|7c9 mcounterwen|7ca mcounterinten|7cb mcounterof|7cc mhint2|7cd mhint3|7d1 usp|7d2 mcins|7d3 mcindex|7d4 mcdata0|7d5 mcdata1|7d6 meicr|7d7 meicr2|7d8 mbeaddr|7e0 mraddr|7e1 mexstatus|7e2 mnmicause|7e3 mnmipc|7f0 mhpmcr|7f1 mhpmsr|7f2 mhpmer|7f3 msmpr|7f4 mteecfg|7f5 mzoneid|7f6 ml2cpid|7f7 ml2wp|7f8 mdtcmcr|'
    + '800 fxcr|9c0 smir|9c1 smel|9c2 smeh|9c3 smcir|be0 mebr|be1 nt_mstatus|be2 nt_mie|be3 nt_mtvec|be4 nt_mtvt|be5 nt_mepc|be6 nt_mcause|be7 nt_mip|be8 nt_mintstate|be9 nt_mxstatus|bea nt_mebr|beb nt_msp|bec t_usp|bed t_mdcr|bee t_mpcr|bef pmpteecfg|fc0 mcpuid|fc1 mapbaddr|fc2 mwmsr|fe0 mhaltcause|fe1 mdbginfo|fe2 mpcfifo'),
  andes: lazy('7c0 milmb|7c1 mdlmb|7c2 mecc_code|7c3 mnvec|7c4 mxstatus|7c5 mpft_ctl|7c6 mhsp_ctl|7c7 msp_bound|7c8 msp_base|7c9 mdcause|7ca mcache_ctl|7cb mcctlbeginaddr|7cc mcctlcommand|7cd mcctldata|7ce mcounterwen|7cf mcounterinten|7d0 mmisc_ctl|7d1 mcountermask_m|7d2 mcountermask_s|7d3 mcountermask_u|7d4 mcounterovf|7d5 mslideleg|7d6 msavestatus|7d7 msaveepc1|7d8 msavecause1|7d9 msaveepc2|7da msavecause2|7db msavedcause1|7dc msavedcause2|7dd mndsx_rdata|7de mndsx_wdata|7df mclk_ctl|7e0 dexc2dbg|7e1 ddcause|7eb pushmxstatus|7ec mirq_entry|7ed mintsel_jal|7ee pushmcause|7ef pushmepc|7f0 mppib|7f1 mfiob|'
    + '800 uitb|801 ucode|809 udcause|80b ucctlbeginaddr|80c ucctlcommand|810 wfe|811 sleepvalue|812 txevt|813 umisc_ctl|9c4 slie|9c5 slip|9c9 sdcause|9cd scctldata|9cf scounterinten|9d0 smisc_ctl|9d1 scountermask_m|9d2 scountermask_s|9d3 scountermask_u|9d4 scounterovf|9e0 scountinhibit|9e3+1*4#3 shpmevent#|bc0+1*4 pmacfg#|bd0+1*16 pmaaddr#|fc0 micm_cfg|fc1 mdcm_cfg|fc2 mmsc_cfg|fc3 mmsc_cfg2|fc4 mmsc_cfg3|fc7 mvec_cfg|fc8 mcrash_statesave|fc9 mstatus_crashsave|fca mrvarch_cfg|fcf mccache_ctl_base|fd0 mhvm_cfg|fd1 mhvmb'),
  nuclei: lazy('7 utvt|45 unxti|46 uintstatus|48 uscratchcsw|49 uscratchcswl|170 smpuswitch0|171 smpuswitch1|190 slwid|1a0+1*4 spmpcfg#|1b0+1*16 spmpaddr#|390 mlwid|4cb ccm_ubeginaddr|4cc ccm_ucommand|4cd ccm_udata|4cf ccm_fpipe|5cb ccm_sbeginaddr|5cc ccm_scommand|5cd ccm_sdata|5f0+2*8 sattri#_base|5f1+2*8 sattri#_mask|7c0 milm_ctl|7c1 mdlm_ctl|7c2 mecc_code|7c3 mnvec|7c4 msubm|7c6 mstack_ctl|7c7 mstack_bound|7c8 mstack_base|7c9 mdcause|7ca mcache_ctl|7cb ccm_mbeginaddr|7cc ccm_mcommand|7cd ccm_mdata|7ce ccm_suen|7d0 mmisc_ctl|7d5 mtspcsw|7d6 msavestatus|7d7 msaveepc1|7d8 msavecause1|7d9 msaveepc2|7da msavecause2|7db msavedcause1|7dc msavedcause2|7dd mtlb_ctl|7de mecc_lock|7e2 mmisc_ctl1|7e3 mshadgprlvl0|7e4 mshadgprlvl1|7e5 meclic_ctl|7e6 mtsp|7e9 lstepforc|7eb pushmsubm|7ec mtvt2|7ed jalmnxti|7ee pushmcause|7ef pushmepc|'
    + '7f0 mppicfg_info|7f1 mfiocfg_info|7f3 mattri0_base|7f4 mattri0_mask|7f5 mattri1_base|7f6 mattri1_mask|7f7 mirgb_info|7f9 mattri2_base|7fa mattri2_mask|7fb mattri3_base|7fc mattri3_mask|7fd mattri4_base|7fe mattri4_mask|801 ucode|810 wfe|811 sleepvalue|812 txevt|813 safety_crc_ctl|814 safety_stl_status|947 jalsnxti|948 stvt2|949 pushscause|94a pushsepc|94b pushssubm|94c popxret|94d stspcsw|9c0 sdcause|9c4 ssubm|9e3 sshadgprlvl0|9e4 sshadgprlvl1|9e5 seclic_ctl|9e6 stsp|bc0 mecc_ctl|bc4 mecc_status|bc8 mmacro_dev_en|bc9 mmacro_noc_en|bca mmacro_ca_en|bd0 irqcip|bd1 irqcie|bd8 msip|bd9 mtimecmp|bda mtime|bdb mstop|be0+2*3#5 mattri#_base|be1+2*3#5 mattri#_mask|dc0 shartid|fc0 micfg_info|fc1 mdcfg_info|fc2 mcfg_info|fc3 mtlbcfg_info'),
  wch: lazy('800 gintenr|804 intsyscr|bc0 corecfgr|bc1 inestcr|bc2 cache_strtg_ctlr|bc3 cache_pmp_ovr|bd0 opcache_ctlr'),
};
/** Maker of the cores a variant of the grammar is for: its control registers have the names of that maker. */
export const csrMaker = (lang: string): string | undefined => (/AndeStar/.test(lang) ? 'andes' : /\bXThead\b/.test(lang) ? 'thead' : /\bNuclei\b/.test(lang) ? 'nuclei' : /\bXW\b/.test(lang) ? 'wch' : undefined);
/** Name of a control register: in the chips or makers given, in this order, or in the specification. */
export const riscvCsr = (n: number, ...of: (string | undefined)[]): string | undefined => { for (const k of of) { const v = k ? CSR_OF[k]?.().get(n) : undefined; if (v) return v; } return CSR().get(n); };
/** Number of a control register from its name (or 0x340, csr340…). */
export function riscvCsrNumber(name: string, ...of: (string | undefined)[]): number | undefined {
  const q = name.toLowerCase(), m = /^(?:csr)?_?(?:0x)?([0-9a-f]{3})$/.exec(q); for (const t of [...of.map((k) => (k ? CSR_OF[k]?.() : undefined)), CSR()]) if (t) for (const [n, v] of t) if (v === q) return n;
  return m && /^(csr|0x)/.test(q) ? parseInt(m[1], 16) : undefined;
}
/** MIPS coprocessor 0: “register.select”. */
export const CP0: Record<string, string> = Object.fromEntries('0.0 Index|0.1 MVPControl|0.2 MVPConf0|0.3 MVPConf1|0.4 VPControl|1.0 Random|1.1 VPEControl|1.2 VPEConf0|1.3 VPEConf1|1.4 YQMask|1.5 VPESchedule|1.6 VPEScheFBack|1.7 VPEOpt|2.0 EntryLo0|2.1 TCStatus|2.2 TCBind|2.3 TCRestart|2.4 TCHalt|2.5 TCContext|2.6 TCSchedule|2.7 TCScheFBack|3.0 EntryLo1|3.1 GlobalNumber|3.7 TCOpt|4.0 Context|4.1 ContextConfig|4.2 UserLocal|4.3 XContextConfig|4.4 DebugContextID|4.5 MemoryMapID|5.0 PageMask|5.1 PageGrain|5.2 SegCtl0|5.3 SegCtl1|5.4 SegCtl2|5.5 PWBase|5.6 PWField|5.7 PWSize|6.0 Wired|6.1 SRSConf0|6.2 SRSConf1|6.3 SRSConf2|6.4 SRSConf3|6.5 SRSConf4|6.6 PWCtl|7.0 HWREna|8.0 BadVAddr|8.1 BadInstr|8.2 BadInstrP|8.3 BadInstrX|9.0 Count|9.6 SAARI|9.7 SAAR|10.0 EntryHi|10.4 GuestCtl1|10.5 GuestCtl2|10.6 GuestCtl3|11.0 Compare|11.4 GuestCtl0Ext|12.0 Status|12.1 IntCtl|12.2 SRSCtl|12.3 SRSMap|12.4 View_IPL|12.5 SRSMap2|12.6 GuestCtl0|12.7 GTOffset|13.0 Cause|13.4 View_RIPL|13.5 NestedExc|14.0 EPC|14.2 NestedEPC|15.0 PRId|15.1 EBase|15.2 CDMMBase|15.3 CMGCRBase|15.4 BEVVA|16.0 Config|16.1 Config1|16.2 Config2|16.3 Config3|16.4 Config4|16.5 Config5|17.0 LLAddr|17.1 MAAR|17.2 MAARI|18.0 WatchLo|19.0 WatchHi|20.0 XContext|22.0 Diagnostic|23.0 Debug|23.1 TraceControl|23.2 TraceControl2|23.3 UserTraceData1|23.4 TraceIBPC|23.5 TraceDBPC|23.6 Debug2|24.0 DEPC|24.2 TraceControl3|24.3 UserTraceData2|25.0 PerfCtl|26.0 ErrCtl|27.0 CacheErr|28.0 TagLo|28.1 DataLo|29.0 TagHi|30.0 ErrorEPC|31.0 DESAVE|31.2 KScratch1|31.3 KScratch2|31.4 KScratch3|31.5 KScratch4|31.6 KScratch5|31.7 KScratch6'.split('|').map((x) => x.split(' ') as [string, string]));
/** Fields of the processor registers whose bits matter most. */
const BITS: Record<string, () => Field[]> = Object.fromEntries(Object.entries({
  CR0: 'PE 0|MP 1|EM 2|TS 3|ET 4|NE 5|WP 16|AM 18|NW 29|CD 30|PG 31',
  CR4: 'VME 0|PVI 1|TSD 2|DE 3|PSE 4|PAE 5|MCE 6|PGE 7|PCE 8|OSFXSR 9|OSXMMEXCPT 10|UMIP 11|LA57 12|VMXE 13|SMXE 14|FSGSBASE 16|PCIDE 17|OSXSAVE 18|KL 19|SMEP 20|SMAP 21|PKE 22|CET 23|PKS 24|UINTR 25',
  EFER: 'SCE 0|LME 8|LMA 10|NXE 11|SVME 12|LMSLE 13|FFXSR 14|TCE 15', APIC_BASE: 'BSP 8|EXTD 10|EN 11', FEATURE_CONTROL: 'LOCK 0|VMX_IN_SMX 1|VMX_OUTSIDE_SMX 2|SENTER 8:7|SGX_LC 17|SGX 18',
  SPEC_CTRL: 'IBRS 0|STIBP 1|SSBD 2', DEBUGCTL: 'LBR 0|BTF 1|TR 6|BTS 7|BTINT 8|FREEZE_LBRS_ON_PMI 11', XCR0: 'X87 0|SSE 1|AVX 2|BNDREGS 3|BNDCSR 4|OPMASK 5|ZMM_HI256 6|HI16_ZMM 7|PKRU 9|XTILECFG 17|XTILEDATA 18', MISC_ENABLE: 'FAST_STRINGS 0|TCC 3|PERF_MON 7|BTS_UNAVAILABLE 11|PEBS_UNAVAILABLE 12|EIST 16|MONITOR 18|LIMIT_CPUID 22|XTPR_DISABLE 23|XD_DISABLE 34|TURBO_DISABLE 38',
  SCTLR: 'M 0|A 1|C 2|CP15BEN 5|SW 10|Z 11|I 12|V 13|RR 14|HA 17|WXN 19|UWXN 20|FI 21|U 22|VE 24|EE 25|NMFI 27|TRE 28|AFE 29|TE 30', SCTLR_EL: 'M 0|A 1|C 2|SA 3|SA0 4|CP15BEN 5|ITD 7|SED 8|UMA 9|EOS 11|I 12|EnDB 13|DZE 14|UCT 15|nTWI 16|nTWE 18|WXN 19|IESB 21|EIS 22|SPAN 23|E0E 24|EE 25|UCI 26|EnDA 27|EnIB 30|EnIA 31',
  HCR_EL2: 'VM 0|SWIO 1|PTW 2|FMO 3|IMO 4|AMO 5|VF 6|VI 7|VSE 8|FB 9|BSU 10:2|DC 12|TWI 13|TWE 14|TID0 15|TID1 16|TID2 17|TID3 18|TSC 19|TIDCP 20|TACR 21|TSW 22|TPC 23|TPU 24|TTLB 25|TVM 26|TGE 27|TDZ 28|HCD 29|TRVM 30|RW 31|CD 32|ID 33|E2H 34|TLOR 35|TERR 36|TEA 37', SCR_EL3: 'NS 0|IRQ 1|FIQ 2|EA 3|SMD 7|HCE 8|SIF 9|RW 10|ST 11|TWI 12|TWE 13', CPACR_EL1: 'ZEN 16:2|FPEN 20:2|SMEN 24:2|TTA 28', CNT_CTL: 'ENABLE 0|IMASK 1|ISTATUS 2',
  MSP430: 'GIE 3|CPUOFF 4|OSCOFF 5|SCG0 6|SCG1 7', mstatus: 'UIE 0|SIE 1|MIE 3|UPIE 4|SPIE 5|UBE 6|MPIE 7|SPP 8|VS 9:2|MPP 11:2|FS 13:2|XS 15:2|MPRV 17|SUM 18|MXR 19|TVM 20|TW 21|TSR 22', mie: 'SSIE 1|MSIE 3|STIE 5|MTIE 7|SEIE 9|MEIE 11', CONTROL: 'nPRIV 0|SPSEL 1|FPCA 2|SFPA 3',
  Status: 'IE 0|EXL 1|ERL 2|KSU 3:2|UX 5|SX 6|KX 7|IM 8:8|NMI 19|SR 20|TS 21|BEV 22|PX 23|MX 24|RE 25|FR 26|RP 27|CU0 28|CU1 29|CU2 30|CU3 31', CRMD: 'PLV 0:2|IE 2|DA 3|PG 4|DATF 5:2|DATM 7:2|WE 9', HID0: 'BTIC 5|DCFI 10|ICFI 11|DLOCK 12|ILOCK 13|DCE 14|ICE 15|NHR 16|DPM 20|SLEEP 21|NAP 22|DOZE 23|EMCP 31', MSR: 'LE 0|RI 1|DR 4|IR 5|IP 6|FE1 8|BE 9|SE 10|FE0 11|ME 12|FP 13|PR 14|EE 15|ILE 16|POW 18',
}).map(([k, v]) => { let t: Field[] | undefined; return [k, () => (t ??= fields(v))]; }));
const ALIAS: [RegExp, string][] = [[/^CR0$/i, 'CR0'], [/^CR4$/i, 'CR4'], [/^SCTLR_EL\d/i, 'SCTLR_EL'], [/^SCTLR$/, 'SCTLR'], [/^HCR_EL2/i, 'HCR_EL2'], [/^SCR_EL3/i, 'SCR_EL3'], [/^CPACR_EL1/i, 'CPACR_EL1'], [/^CNT\w+_CTL/i, 'CNT_CTL'], [/^[ms]status$/, 'mstatus'], [/^[ms]i[ep]$/, 'mie'], [/^HID0/, 'HID0']];
export function bitFields(name: string): Field[] | undefined { const k = ALIAS.find(([r]) => r.test(name))?.[1] ?? name.replace(/ .*$/, ''); return BITS[k]?.(); }

/** Bits of a mask in words: the fields that cover it, then the numbers of the others. */
export function namedBits(mask: bigint, l: Field[] | undefined, size = 4): string {
  let left = mask; const out: string[] = [], all = (1n << BigInt(size * 8)) - 1n;
  if (mask === all) return 'all bits';
  for (const f of l ?? []) { const m = ((1n << BigInt(f.width)) - 1n) << BigInt(f.lsb); if (left & m) { out.push((left & m) === m || f.width === 1 ? f.name : `${f.name}[${list((left & m) >> BigInt(f.lsb))}]`); left &= ~m; } }
  if (left) out.push(`bit${left & (left - 1n) ? 's' : ''} ${list(left)}`);
  return out.join(', ');
}
function list(m: bigint): string { const out: string[] = []; for (let i = 0; m >> BigInt(i); i++) { if (!((m >> BigInt(i)) & 1n)) continue; let j = i; while ((m >> BigInt(j + 1)) & 1n) j++; out.push(j > i + 1 ? `${i}–${j}` : j > i ? `${i}, ${j}` : String(i)); i = j; } return out.join(', '); }
/** Value of a register in words: single-bit fields that are set, value of the others. */
export function namedValue(v: bigint, l: Field[] | undefined): string {
  if (!l?.length) return '';
  const out: string[] = []; let left = v;
  for (const f of l) { const m = (1n << BigInt(f.width)) - 1n, x = (v >> BigInt(f.lsb)) & m; left &= ~(m << BigInt(f.lsb)); if (!x) continue; const t = f.values?.get(Number(x)); out.push(f.width === 1 ? f.name : `${f.name}=${t ?? x}`); }
  if (out.length > 12) return `${out.slice(0, 12).join(', ')}, and ${out.length - 12} more`;
  return out.join(', ') + (left && out.length ? ` + 0x${left.toString(16)}` : '');
}

// ───── Memory maps written by hand ─────
/**
 * One peripheral per line: “NAME@base+size REG@off:size{FIELD lsb:width,…} …”. Without @, a register follows the previous
 * one; “REG#@off*count+step” repeats. Default register size: given after the peripheral (“/2”).
 */
function map(id: string, title: string, cpu: string[], text: string, interrupts: Record<number, string> = {}): Chip {
  const peripherals: Peripheral[] = [], had = new Map<string, string>();
  for (const line of text.trim().split('\n')) {
    // “SCI1=SCI0@D0”: the same block elsewhere; “SCI0!”: the number of the block goes into the names of its registers
    const twin = /^(\w+)=(\w+)@([0-9A-Fa-f]+)$/.exec(line.trim()), l = twin ? had.get(twin[2])!.replace(/^\w+(!?)@[0-9A-Fa-f]+/, (_, k) => `${twin[1]}${k}@${twin[3]}`) : line.trim();
    const [head, ...regs] = l.split(/\s+(?![^{]*\})/), m = /^(\w*)!?@([0-9A-Fa-f]+)\+([0-9A-Fa-f]+)(?:\/(\d))?$/.exec(head)!, def = Number(m[4] ?? 4), registers: Register[] = []; let at = 0;
    had.set(m[1], l); const own = head.includes('!') ? /^(\D+)(\d+)$/.exec(m[1]) : null, named = (n: string) => (own ? (n.startsWith(own[1]) ? `${m[1]}${n.slice(own[1].length)}` : `${n}${own[2]}`) : n);
    for (const r of regs) {
      const q = /^([^@:{*]+)(?:@([0-9A-Fa-f]+))?(?:\*(\d+)\+([0-9A-Fa-f]+))?(?::(\d+))?(?:\{([^}]*)\})?$/.exec(r); if (!q) throw new Error(`memory map ${id}: ${r}`);
      const off = q[2] !== undefined ? parseInt(q[2], 16) : at, size = Number(q[5] ?? def), n = Number(q[3] ?? 1), step = parseInt(q[4] ?? '0', 16), f = q[6] ? fields(q[6].split(',').join('|')) : [];
      for (let i = 0; i < n; i++) registers.push({ name: named(q[1].replace('#', String(i))), off: off + i * step, size, fields: f });
      at = off + size;
    }
    peripherals.push({ name: m[1], base: parseInt(m[2], 16), size: parseInt(m[3], 16), registers: registers.sort((a, b) => a.off - b.off) });
  }
  return { id, title, cpu, peripherals, interrupts: new Map(Object.entries(interrupts).map(([k, v]) => [Number(k), v])) };
}
const CORTEX_M = `
ITM@E0000000+1000 STIM#@0*32+4 TER@E00 TPR@E40 TCR@E80{ITMENA 0,TSENA 1,SYNCENA 2,TXENA 3,SWOENA 4} LAR@FB0 LSR@FB4
DWT@E0001000+1000 CTRL@0{CYCCNTENA 0,POSTPRESET 1:4,POSTCNT 5:4,CYCTAP 9,SYNCTAP 10:2,PCSAMPLENA 12,EXCTRCENA 16} CYCCNT CPICNT EXCCNT SLEEPCNT LSUCNT FOLDCNT PCSR COMP#@20*4+10 MASK#@24*4+10 FUNCTION#@28*4+10 LAR@FB0
FPB@E0002000+1000 CTRL@0{ENABLE 0,KEY 1} REMAP COMP#@8*8+4
ICB@E000E000+10 ICTR@4 ACTLR@8
SysTick@E000E010+10 CTRL@0{ENABLE 0,TICKINT 1,CLKSOURCE 2,COUNTFLAG 16} LOAD VAL CALIB
NVIC@E000E100+400 ISER#@0*16+4 ICER#@80*16+4 ISPR#@100*16+4 ICPR#@180*16+4 IABR#@200*16+4 ITNS#@280*16+4 IPR#@300*64+4
SCB@E000ED00+90 CPUID@0 ICSR{VECTACTIVE 0:9,RETTOBASE 11,VECTPENDING 12:9,ISRPENDING 22,PENDSTCLR 25,PENDSTSET 26,PENDSVCLR 27,PENDSVSET 28,NMIPENDSET 31} VTOR AIRCR{VECTRESET 0,VECTCLRACTIVE 1,SYSRESETREQ 2,SYSRESETREQS 3,PRIGROUP 8:3,BFHFNMINS 13,PRIS 14,ENDIANNESS 15,VECTKEY 16:16} SCR{SLEEPONEXIT 1,SLEEPDEEP 2,SLEEPDEEPS 3,SEVONPEND 4} CCR{NONBASETHRDENA 0,USERSETMPEND 1,UNALIGN_TRP 3,DIV_0_TRP 4,BFHFNMIGN 8,STKALIGN 9,DC 16,IC 17,BP 18} SHPR1 SHPR2 SHPR3 SHCSR{MEMFAULTACT 0,BUSFAULTACT 1,USGFAULTACT 3,SVCALLACT 7,MONITORACT 8,PENDSVACT 10,SYSTICKACT 11,MEMFAULTENA 16,BUSFAULTENA 17,USGFAULTENA 18,SECUREFAULTENA 19} CFSR HFSR{VECTTBL 1,FORCED 30,DEBUGEVT 31} DFSR MMFAR BFAR AFSR ID_PFR0 ID_PFR1 ID_DFR0 ID_AFR0 ID_MMFR#@50*4+4 ID_ISAR#@60*5+4 CLIDR@78 CTR CCSIDR CSSELR CPACR{CP10 20:2,CP11 22:2} NSACR
MPU@E000ED90+40 TYPE@0 CTRL{ENABLE 0,HFNMIENA 1,PRIVDEFENA 2} RNR RBAR RASR RBAR_A1 RASR_A1 RBAR_A2 RASR_A2 RBAR_A3 RASR_A3 MAIR0@30 MAIR1
SAU@E000EDD0+20 CTRL@0{ENABLE 0,ALLNS 1} TYPE RNR RBAR RLAR{ENABLE 0,NSC 1} SFSR SFAR
CoreDebug@E000EDF0+30 DHCSR@0{C_DEBUGEN 0,C_HALT 1,C_STEP 2,C_MASKINTS 3,S_REGRDY 16,S_HALT 17,S_SLEEP 18,S_LOCKUP 19} DCRSR DCRDR DEMCR{VC_CORERESET 0,VC_MMERR 4,VC_NOCPERR 5,VC_CHKERR 6,VC_STATERR 7,VC_BUSERR 8,VC_INTERR 9,VC_HARDERR 10,MON_EN 16,MON_PEND 17,MON_STEP 18,TRCENA 24} DAUTHCTRL@14 DSCSR
SCB2@E000EF00+100 STIR@0 FPCCR@34{LSPACT 0,LSPEN 30,ASPEN 31} FPCAR FPDSCR MVFR0 MVFR1 MVFR2 ICIALLU@50 ICIMVAU@58 DCIMVAC DCISW DCCMVAU DCCMVAC DCCSW DCCIMVAC DCCISW ITCMCR@90 DTCMCR AHBPCR CACR AHBSCR ABFSR@A8
TPIU@E0040000+1000 SSPSR@0 CSPSR ACPR@10 SPPR@F0 FFSR@300 FFCR
ETM@E0041000+1000
ROM_TABLE@E00FF000+1000
SCB_NS@E002ED00+90 CPUID@0 ICSR VTOR AIRCR SCR CCR
SysTick_NS@E002E010+10 CTRL@0{ENABLE 0,TICKINT 1,CLKSOURCE 2,COUNTFLAG 16} LOAD VAL CALIB
NVIC_NS@E002E100+400`;
const PC = `
BDA@400+100
VGA_GRAPHICS@A0000+10000
VGA_MONO_TEXT@B0000+8000
VGA_TEXT@B8000+8000
VIDEO_BIOS@C0000+10000
BIOS_SHADOW@E0000+20000
PCI_ECAM@E0000000+10000000
IOAPIC@FEC00000+100 IOREGSEL@0 IOWIN@10 EOI@40
TPM_TIS@FED40000+5000 TPM_ACCESS@0:1 TPM_INT_ENABLE@8 TPM_INT_VECTOR@C:1 TPM_INT_STATUS@10 TPM_INTF_CAPABILITY TPM_STS TPM_DATA_FIFO@24 TPM_INTERFACE_ID@30 TPM_XDATA_FIFO@80 TPM_DID_VID@F00 TPM_RID
HPET@FED00000+400/8 CAPABILITIES@0 CONFIG@10 STATUS@20 COUNTER@F0 TIMER#_CONFIG@100*8+20 TIMER#_COMPARATOR@108*8+20 TIMER#_FSB_ROUTE@110*8+20
MCHBAR@FED10000+8000
DMIBAR@FED18000+1000
EPBAR@FED19000+1000
RCBA@FED1C000+4000 SPI_BFPREG@3800 SPI_HSFS@3804:2 SPI_HSFC@3806:2 SPI_FADDR@3808 SPI_FDATA#@3810*16+4 SPI_FRAP@3850 SPI_FREG#@3854*5+4 SPI_PR#@3874*5+4
TXT_PRIVATE@FED20000+10000 STS@0 ESTS@8 ERRORCODE@30 CMD_RESET@38 CMD_CLOSE_PRIVATE@48 VER_FSBIF@100 DIDVID@110:8 HEAP_BASE@300 HEAP_SIZE@308 SINIT_BASE@270 SINIT_SIZE@278 DPR@330
TXT_PUBLIC@FED30000+10000 STS@0 ESTS@8 ERRORCODE@30 DIDVID@110:8 HEAP_BASE@300 HEAP_SIZE@308 SINIT_BASE@270 SINIT_SIZE@278 DPR@330
VTD@FED90000+2000 VER@0 CAP@8:8 ECAP@10:8 GCMD@18 GSTS@1C RTADDR@20:8 CCMD@28:8 FSTS@34 FECTL FEDATA FEADDR PMEN@64 PLMBASE PLMLIMIT PHMBASE:8 PHMLIMIT:8 IQH@80:8 IQT@88:8 IQA@90:8 IRTA@B8:8
LAPIC@FEE00000+1000 ID@20 VERSION@30 TPR@80 APR@90 PPR@A0 EOI@B0 LDR@D0 DFR@E0 SVR@F0 ISR#@100*8+10 TMR#@180*8+10 IRR#@200*8+10 ESR@280 LVT_CMCI@2F0 ICR_LOW@300 ICR_HIGH@310 LVT_TIMER@320 LVT_THERMAL@330 LVT_PERF@340 LVT_LINT0@350 LVT_LINT1@360 LVT_ERROR@370 TIMER_INITIAL@380 TIMER_CURRENT@390 TIMER_DIVIDE@3E0
BIOS_FLASH@FF000000+1000000`;
const GBA = `
LCD@4000000+60/2 DISPCNT@0{MODE 0:3,FRAME 4,HBLANK_FREE 5,OBJ_1D 6,FORCED_BLANK 7,BG0 8,BG1 9,BG2 10,BG3 11,OBJ 12,WIN0 13,WIN1 14,OBJWIN 15} GREENSWAP DISPSTAT{VBLANK 0,HBLANK 1,VCOUNT 2,VBLANK_IRQ 3,HBLANK_IRQ 4,VCOUNT_IRQ 5} VCOUNT BG#CNT@8*4+2 BG#HOFS@10*4+4 BG#VOFS@12*4+4 BG2PA@20 BG2PB BG2PC BG2PD BG2X:4 BG2Y:4 BG3PA BG3PB BG3PC BG3PD BG3X:4 BG3Y:4 WIN0H WIN1H WIN0V WIN1V WININ WINOUT MOSAIC BLDCNT@50 BLDALPHA BLDY
SOUND@4000060+48/2 SOUND1CNT_L@0 SOUND1CNT_H SOUND1CNT_X SOUND2CNT_L@8 SOUND2CNT_H@C SOUND3CNT_L@10 SOUND3CNT_H SOUND3CNT_X SOUND4CNT_L@18 SOUND4CNT_H@1C SOUNDCNT_L@20 SOUNDCNT_H SOUNDCNT_X SOUNDBIAS@28 WAVE_RAM#@30*4+4:4 FIFO_A@40:4 FIFO_B:4
DMA@40000B0+30 DMA#SAD@0*4+C DMA#DAD@4*4+C DMA#CNT_L@8*4+C:2 DMA#CNT_H@A*4+C:2{DEST 5:2,SOURCE 7:2,REPEAT 9,WORD 10,TIMING 12:2,IRQ 14,ENABLE 15}
TIMER@4000100+10/2 TM#CNT_L@0*4+4 TM#CNT_H@2*4+4{PRESCALER 0:2,CASCADE 2,IRQ 6,ENABLE 7}
SERIAL@4000120+40/2 SIOMULTI#@0*4+2 SIOCNT@8 SIOMLT_SEND RCNT@14 JOYCNT@20 JOY_RECV@30:4 JOY_TRANS:4 JOYSTAT
KEYPAD@4000130+4/2 KEYINPUT@0{A 0,B 1,SELECT 2,START 3,RIGHT 4,LEFT 5,UP 6,DOWN 7,R 8,L 9} KEYCNT
INTERRUPT@4000200+10/2 IE@0{VBLANK 0,HBLANK 1,VCOUNT 2,TIMER0 3,TIMER1 4,TIMER2 5,TIMER3 6,SERIAL 7,DMA0 8,DMA1 9,DMA2 10,DMA3 11,KEYPAD 12,GAMEPAK 13} IF WAITCNT IME@8
SYSTEM@4000300+4/1 POSTFLG@0 HALTCNT
MEMCNT@4000800+4 MEMCNT@0
PALETTE_RAM@5000000+400
VRAM@6000000+18000
OAM@7000000+400
CART_GPIO@80000C4+6/2 DATA@0 DIRECTION CONTROL
CART_SRAM@E000000+10000`;
const NDS = `
LCD_A@4000000+70/2 DISPCNT@0:4 DISPSTAT VCOUNT BG#CNT@8*4+2 BG#HOFS@10*4+4 BG#VOFS@12*4+4 BG2PA@20 BG2PB BG2PC BG2PD BG2X:4 BG2Y:4 BG3PA BG3PB BG3PC BG3PD BG3X:4 BG3Y:4 WIN0H WIN1H WIN0V WIN1V WININ WINOUT MOSAIC BLDCNT@50 BLDALPHA BLDY DISP3DCNT@60 DISPCAPCNT@64:4 DISP_MMEM_FIFO:4 MASTER_BRIGHT
DMA@40000B0+40 DMA#SAD@0*4+C DMA#DAD@4*4+C DMA#CNT@8*4+C DMA#FILL@30*4+4
TIMER@4000100+10/2 TM#CNT_L@0*4+4 TM#CNT_H@2*4+4{PRESCALER 0:2,CASCADE 2,IRQ 6,ENABLE 7}
KEYPAD@4000130+10/2 KEYINPUT@0 KEYCNT RCNT@4 EXTKEYIN@6 RTC@8
IPC@4000180+10 IPCSYNC@0:2 IPCFIFOCNT@4:2 IPCFIFOSEND@8
CARD@40001A0+20 AUXSPICNT@0:2 AUXSPIDATA@2:2 ROMCTRL COMMAND:8
SPI@40001C0+4/2 SPICNT@0 SPIDATA
INTERRUPT@4000200+20 EXMEMCNT@4:2 WIFIWAITCNT:2 IME IE@10 IF
VRAM_CONTROL@4000240+10/1 VRAMCNT_A@0 VRAMCNT_B VRAMCNT_C VRAMCNT_D VRAMCNT_E VRAMCNT_F VRAMCNT_G WRAMCNT VRAMCNT_H VRAMCNT_I
MATH@4000280+40/8 DIVCNT@0:2 DIV_NUMER@10 DIV_DENOM DIV_RESULT DIVREM_RESULT SQRTCNT@30:2 SQRT_RESULT@34:4 SQRT_PARAM
SYSTEM@4000300+10/2 POSTFLG@0:1 HALTCNT@1:1 POWCNT@4 BIOSPROT@8:4
GPU3D@4000320+300 RDLINES_COUNT@0 EDGE_COLOR#@10*8+2:2 ALPHA_TEST_REF@20 CLEAR_COLOR@30 CLEAR_DEPTH:2 CLRIMAGE_OFFSET:2 FOG_COLOR FOG_OFFSET FOG_TABLE@40 TOON_TABLE@60 GXFIFO@E0 MTX_MODE@120 MTX_PUSH MTX_POP MTX_STORE MTX_RESTORE MTX_IDENTITY MTX_LOAD_4x4 MTX_LOAD_4x3 MTX_MULT_4x4 MTX_MULT_4x3 MTX_MULT_3x3 MTX_SCALE MTX_TRANS COLOR@160 NORMAL TEXCOORD VTX_16 VTX_10 VTX_XY VTX_XZ VTX_YZ VTX_DIFF POLYGON_ATTR TEXIMAGE_PARAM PLTT_BASE DIF_AMB@1A0 SPE_EMI LIGHT_VECTOR LIGHT_COLOR SHININESS BEGIN_VTXS@1E0 END_VTXS SWAP_BUFFERS@220 VIEWPORT@260 BOX_TEST@2A0 POS_TEST VEC_TEST GXSTAT@2E0 RAM_COUNT DISP_1DOT_DEPTH@2F0
SOUND@4000400+120 SOUND#CNT@0*16+10 SOUND#SAD@4*16+10 SOUND#TMR@8*16+10:2 SOUND#PNT@A*16+10:2 SOUND#LEN@C*16+10 SOUNDCNT@100:2 SOUNDBIAS@104:2 SNDCAP0CNT@108:1 SNDCAP1CNT:1
LCD_B@4001000+70/2 DISPCNT@0:4 BG#CNT@8*4+2 BG#HOFS@10*4+4 BG#VOFS@12*4+4 BLDCNT@50 BLDALPHA BLDY MASTER_BRIGHT@6C
FIFO@4100000+20 IPCFIFORECV@0 CARD_DATA@10
WIFI@4800000+10000
PALETTE_RAM@5000000+800
VRAM@6000000+900000
OAM@7000000+800`;
const PSX = `
SCRATCHPAD@1F800000+400
MEMORY_CONTROL@1F801000+24 EXP1_BASE@0 EXP2_BASE EXP1_DELAY EXP3_DELAY BIOS_ROM SPU_DELAY CDROM_DELAY EXP2_DELAY COM_DELAY
JOYPAD@1F801040+10/2 JOY_DATA@0:4 JOY_STAT:4 JOY_MODE JOY_CTRL JOY_BAUD@E
SERIAL@1F801050+10/2 SIO_DATA@0:4 SIO_STAT:4 SIO_MODE SIO_CTRL SIO_MISC SIO_BAUD
RAM_SIZE@1F801060+4 RAM_SIZE@0
INTERRUPT@1F801070+8 I_STAT@0{VBLANK 0,GPU 1,CDROM 2,DMA 3,TMR0 4,TMR1 5,TMR2 6,JOYPAD 7,SIO 8,SPU 9,LIGHTPEN 10} I_MASK{VBLANK 0,GPU 1,CDROM 2,DMA 3,TMR0 4,TMR1 5,TMR2 6,JOYPAD 7,SIO 8,SPU 9,LIGHTPEN 10}
DMA@1F801080+78 MDEC_IN_MADR@0 MDEC_IN_BCR MDEC_IN_CHCR MDEC_OUT_MADR@10 MDEC_OUT_BCR MDEC_OUT_CHCR GPU_MADR@20 GPU_BCR GPU_CHCR CDROM_MADR@30 CDROM_BCR CDROM_CHCR SPU_MADR@40 SPU_BCR SPU_CHCR PIO_MADR@50 PIO_BCR PIO_CHCR OTC_MADR@60 OTC_BCR OTC_CHCR DPCR@70 DICR
TIMER@1F801100+30 T#_COUNT@0*3+10 T#_MODE@4*3+10 T#_TARGET@8*3+10
CDROM@1F801800+4/1 INDEX_STATUS@0 COMMAND_RESPONSE PARAMETER_DATA REQUEST_INTERRUPT
GPU@1F801810+8 GP0_READ@0 GP1_STAT
MDEC@1F801820+8 MDEC0@0 MDEC1
SPU@1F801C00+280/2 VOICE#_VOL_L@0*24+10 VOICE#_VOL_R@2*24+10 VOICE#_PITCH@4*24+10 VOICE#_START@6*24+10 VOICE#_ADSR@8*24+10:4 VOICE#_ADSR_VOL@C*24+10 VOICE#_REPEAT@E*24+10 MAIN_VOL_L@180 MAIN_VOL_R REVERB_VOL_L REVERB_VOL_R KEY_ON:4 KEY_OFF:4 FM_MODE:4 NOISE_MODE:4 REVERB_MODE:4 ENDX:4 REVERB_BASE@1A2 IRQ_ADDR TRANSFER_ADDR TRANSFER_FIFO SPUCNT TRANSFER_CTRL SPUSTAT CD_VOL_L CD_VOL_R EXT_VOL_L EXT_VOL_R
EXPANSION2@1F802000+80/1 DUART_MODE@20 DUART_STATUS DUART_COMMAND DUART_DATA POST@41
BIOS@1FC00000+80000
CACHE@FFFE0130+4 CACHE_CONTROL@0`;
const N64 = `
SP_DMEM@4000000+1000
SP_IMEM@4001000+1000
SP@4040000+20 SP_MEM_ADDR@0 SP_DRAM_ADDR SP_RD_LEN SP_WR_LEN SP_STATUS SP_DMA_FULL SP_DMA_BUSY SP_SEMAPHORE
SP_PC@4080000+8 SP_PC@0 SP_IBIST
DPC@4100000+20 DPC_START@0 DPC_END DPC_CURRENT DPC_STATUS DPC_CLOCK DPC_BUFBUSY DPC_PIPEBUSY DPC_TMEM
DPS@4200000+10 DPS_TBIST@0 DPS_TEST_MODE DPS_BUFTEST_ADDR DPS_BUFTEST_DATA
MI@4300000+10 MI_MODE@0 MI_VERSION MI_INTR{SP 0,SI 1,AI 2,VI 3,PI 4,DP 5} MI_INTR_MASK
VI@4400000+38 VI_CONTROL@0 VI_ORIGIN VI_WIDTH VI_V_INTR VI_V_CURRENT VI_BURST VI_V_SYNC VI_H_SYNC VI_H_SYNC_LEAP VI_H_VIDEO VI_V_VIDEO VI_V_BURST VI_X_SCALE VI_Y_SCALE
AI@4500000+18 AI_DRAM_ADDR@0 AI_LEN AI_CONTROL AI_STATUS AI_DACRATE AI_BITRATE
PI@4600000+34 PI_DRAM_ADDR@0 PI_CART_ADDR PI_RD_LEN PI_WR_LEN PI_STATUS PI_DOM1_LAT PI_DOM1_PWD PI_DOM1_PGS PI_DOM1_RLS PI_DOM2_LAT PI_DOM2_PWD PI_DOM2_PGS PI_DOM2_RLS
RI@4700000+20 RI_MODE@0 RI_CONFIG RI_CURRENT_LOAD RI_SELECT RI_REFRESH RI_LATENCY RI_RERROR RI_WERROR
SI@4800000+1C SI_DRAM_ADDR@0 SI_PIF_AD_RD64B SI_PIF_AD_WR64B@10 SI_STATUS@18
CART_SAVE@8000000+8000000
CART_ROM@10000000+FC00000
PIF_ROM@1FC00000+7C0
PIF_RAM@1FC007C0+40`;
const MEGADRIVE = `
Z80_RAM@A00000+2000
YM2612@A04000+4/1 ADDRESS0@0 DATA0 ADDRESS1 DATA1
Z80_BANK@A06000+1/1 BANK@0
IO@A10000+20/1 VERSION@1 DATA1@3 DATA2@5 DATA3@7 CTRL1@9 CTRL2@B CTRL3@D TXDATA1@F RXDATA1@11 SCTRL1@13 TXDATA2@15 RXDATA2@17 SCTRL2@19 TXDATA3@1B RXDATA3@1D SCTRL3@1F
MEMORY_MODE@A11000+2/2 MODE@0
Z80_CONTROL@A11100+102/2 BUSREQ@0 RESET@100
MEGA_CD@A12000+40/2 RESET_HALT@0 MEMORY_MODE CDC_MODE HINT_VECTOR CDC_HOST_DATA STOPWATCH@C COMM_FLAGS@E
CART_MAPPER@A130F0+10/1 SRAM_CONTROL@1 BANK1@3 BANK2@5 BANK3@7 BANK4@9 BANK5@B BANK6@D BANK7@F
TMSS@A14000+104 TMSS_SEGA@0 TMSS_CART@100:2
SUPER_32X@A15100+40/2 ADAPTER_CONTROL@0 INTERRUPT_CONTROL BANK_SET DREQ_CONTROL
VDP@C00000+20/2 DATA@0 DATA_MIRROR CONTROL CONTROL_MIRROR HV_COUNTER PSG@11:1`;
const NES = `
PPU@2000+8/1 PPUCTRL@0{NAMETABLE 0:2,INCREMENT 2,SPRITE_TABLE 3,BG_TABLE 4,SPRITE_SIZE 5,NMI 7} PPUMASK PPUSTATUS{OVERFLOW 5,SPRITE0_HIT 6,VBLANK 7} OAMADDR OAMDATA PPUSCROLL PPUADDR PPUDATA
APU@4000+18/1 SQ1_VOL@0 SQ1_SWEEP SQ1_LO SQ1_HI SQ2_VOL SQ2_SWEEP SQ2_LO SQ2_HI TRI_LINEAR TRI_LO@A TRI_HI NOISE_VOL NOISE_LO@E NOISE_HI DMC_FREQ DMC_RAW DMC_START DMC_LEN OAMDMA SND_CHN JOY1 JOY2_FRAME
CART_RAM@6000+2000
MAPPER@8000+8000`;
const GAMECUBE = `
CP@C000000+80/2 STATUS@0 CONTROL CLEAR@4 TOKEN@E
PE@C001000+10/2
VI@C002000+80/2 VTR@0 DCR HTR0:4 HTR1:4 VTO:4 VTE:4 BBEI:4 BBOI:4 TFBL:4 TFBR:4 BFBL:4 BFBR:4 DPV DPH DI0:4 DI1:4 DI2:4 DI3:4 DL0:4 DL1:4 HSW HSR VICLK@6C VISEL
PI@C003000+30 INTSR@0 INTMR FIFO_BASE@C FIFO_END FIFO_WPTR RESET@24 CHIP_ID@2C
MI@C004000+80
DSP@C005000+40/2 DSP_MBOX_H@0 DSP_MBOX_L CPU_MBOX_H CPU_MBOX_L DSP_CSR@A AR_SIZE@12 AR_MODE@16 AR_REFRESH@1A AR_DMA_MMADDR@20:4 AR_DMA_ARADDR:4 AR_DMA_CNT:4 AUDIO_DMA_START@30:4 AUDIO_DMA_LEN@36 AUDIO_DMA_LEFT@3A
DI@C006000+28 DISR@0 DICVR DICMDBUF0 DICMDBUF1 DICMDBUF2 DIMAR DILENGTH DICR DIIMMBUF DICFG
SI@C006400+100 SIC#OUTBUF@0*4+C SIC#INBUFH@4*4+C SIC#INBUFL@8*4+C SIPOLL@30 SICOMCSR SISR SIEXILK SI_BUFFER@80
EXI@C006800+3C EXI#CSR@0*3+14 EXI#MAR@4*3+14 EXI#LENGTH@8*3+14 EXI#CR@C*3+14 EXI#DATA@10*3+14
AI@C006C00+10 AICR@0 AIVR AISCNT AIIT
GX_FIFO@C008000+4 FIFO@0
WII_IPC@D000000+40 PPCMSG@0 PPCCTRL ARMMSG ARMCTRL TIMER ALARM PPCIRQFLAG@30 PPCIRQMASK ARMIRQFLAG ARMIRQMASK
WII_GPIO@D0000C0+40 GPIOB_OUT@0 GPIOB_DIR GPIOB_IN
WII_DI@D006000+28 DISR@0 DICVR DICMDBUF0 DICMDBUF1 DICMDBUF2 DIMAR DILENGTH DICR DIIMMBUF DICFG
WII_SI@D006400+100 SIC#OUTBUF@0*4+C SIC#INBUFH@4*4+C SIC#INBUFL@8*4+C SIPOLL@30 SICOMCSR SISR SIEXILK
WII_EXI@D006800+3C EXI#CSR@0*3+14 EXI#MAR@4*3+14 EXI#LENGTH@8*3+14 EXI#CR@C*3+14 EXI#DATA@10*3+14
WII_AI@D006C00+10 AICR@0 AIVR AISCNT AIIT
LOCKED_CACHE@E0000000+4000`;
const AMIGA = `
CIAB@BFD000+F01/1 PRA@0 PRB@100 DDRA@200 DDRB@300 TALO@400 TAHI@500 TBLO@600 TBHI@700 TODLO@800 TODMID@900 TODHI@A00 SDR@C00 ICR@D00 CRA@E00 CRB@F00
CIAA@BFE001+F01/1 PRA@0{OVL 0,LED 1,CHNG 2,WPRO 3,TK0 4,RDY 5,FIR0 6,FIR1 7} PRB@100 DDRA@200 DDRB@300 TALO@400 TAHI@500 TBLO@600 TBHI@700 TODLO@800 TODMID@900 TODHI@A00 SDR@C00 ICR@D00 CRA@E00 CRB@F00
RTC@DC0000+40
CUSTOM@DFF000+200/2 DMACONR@2 VPOSR VHPOSR DSKDATR JOY0DAT JOY1DAT CLXDAT ADKCONR POT0DAT POT1DAT POTGOR SERDATR DSKBYTR INTENAR INTREQR DSKPT:4 DSKLEN DSKDAT REFPTR VPOSW VHPOSW COPCON SERDAT SERPER POTGO JOYTEST STREQU STRVBL STRHOR STRLONG BLTCON0 BLTCON1 BLTAFWM BLTALWM BLTCPT:4 BLTBPT:4 BLTAPT:4 BLTDPT:4 BLTSIZE BLTCON0L BLTSIZV BLTSIZH BLTCMOD BLTBMOD BLTAMOD BLTDMOD BLTCDAT@70 BLTBDAT BLTADAT SPRHDAT@78 LISAID@7C DSKSYNC COP1LC:4 COP2LC:4 COPJMP1 COPJMP2 COPINS DIWSTRT DIWSTOP DDFSTRT DDFSTOP DMACON{AUD0EN 0,AUD1EN 1,AUD2EN 2,AUD3EN 3,DSKEN 4,SPREN 5,BLTEN 6,COPEN 7,BPLEN 8,DMAEN 9,BLTPRI 10,SETCLR 15} CLXCON INTENA{TBE 0,DSKBLK 1,SOFT 2,PORTS 3,COPER 4,VERTB 5,BLIT 6,AUD0 7,AUD1 8,AUD2 9,AUD3 10,RBF 11,DSKSYN 12,EXTER 13,INTEN 14,SETCLR 15} INTREQ ADKCON AUD#LC@A0*4+10:4 AUD#LEN@A4*4+10 AUD#PER@A6*4+10 AUD#VOL@A8*4+10 AUD#DAT@AA*4+10 BPL1PT@E0:4 BPL2PT:4 BPL3PT:4 BPL4PT:4 BPL5PT:4 BPL6PT:4 BPL7PT:4 BPL8PT:4 BPLCON0 BPLCON1 BPLCON2 BPLCON3 BPL1MOD BPL2MOD BPLCON4 CLXCON2 BPL1DAT BPL2DAT BPL3DAT BPL4DAT BPL5DAT BPL6DAT BPL7DAT BPL8DAT SPR#PT@120*8+4:4 SPR#POS@140*8+8 SPR#CTL@142*8+8 SPR#DATA@144*8+8 SPR#DATB@146*8+8 COLOR#@180*32+2 HTOTAL@1C0 HSSTOP HBSTRT HBSTOP VTOTAL VSSTOP VBSTRT VBSTOP BEAMCON0@1DC HSSTRT VSSTRT HCENTER DIWHIGH FMODE@1FC
AUTOCONFIG@E80000+10000`;

const MCS51 = `
@80+80/1 P0@0 SP DPL DPH PCON@7{IDL 0,PD 1,GF0 2,GF1 3,SMOD 7} TCON@8{IT0 0,IE0 1,IT1 2,IE1 3,TR0 4,TF0 5,TR1 6,TF1 7} TMOD{T0_MODE 0:2,T0_COUNTER 2,T0_GATE 3,T1_MODE 4:2,T1_COUNTER 6,T1_GATE 7} TL0 TL1 TH0 TH1 P1@10 SCON@18{RI 0,TI 1,RB8 2,TB8 3,REN 4,SM2 5,SM1 6,SM0 7} SBUF P2@20 IE@28{EX0 0,ET0 1,EX1 2,ET1 3,ES 4,ET2 5,EA 7} P3@30{RXD 0,TXD 1,INT0 2,INT1 3,T0 4,T1 5,WR 6,RD 7} IP@38{PX0 0,PT0 1,PX1 2,PT1 3,PS 4,PT2 5} PSW@50{P 0,F1 1,OV 2,RS 3:2,F0 5,AC 6,CY 7} ACC@60 B@70`;

// MC9S12 family (data sheets of the MC9S12D parts): the blocks keep their place across most S12 and S12X parts
const HCS12 = `
PORTS@0+A/1 PORTA@0 PORTB DDRA DDRB PORTE@8 DDRE
MEBI@A+16/1 PEAR@0 MODE PUCR RDRIV EBICTL INITRM@6 INITRG INITEE MISC ITCR@B ITEST PARTIDH@10 PARTIDL MEMSIZ0 MEMSIZ1 INTCR HPRIO
BREAKPOINT@28+8/1 BKPCT0@0 BKPCT1 BKP0X BKP0H BKP0L BKP1X BKP1H BKP1L
MMC@30+4/1 PPAGE@0 PORTK@2 DDRK
CRG@34+C/1 SYNR@0 REFDV CTFLG CRGFLG{SCM 0,SCMIF 1,TRACK 2,LOCK 3,LOCKIF 4,LVRF 5,PORF 6,RTIF 7} CRGINT{SCMIE 1,LOCKIE 4,RTIE 7} CLKSEL{COPWAI 0,RTIWAI 1,CWAI 2,PLLWAI 3,ROAWAI 4,SYSWAI 5,PSTP 6,PLLSEL 7} PLLCTL{SCME 0,PCE 1,PRE 2,ACQ 4,AUTO 5,PLLON 6,CME 7} RTICTL COPCTL{CR 0:3,RSBCK 6,WCOP 7} FORBYP CTCTL ARMCOP
TIMER@40+40/1 TIOS@0 CFORC OC7M OC7D TCNT:2 TSCR1{TFFCA 4,TSFRZ 5,TSWAI 6,TEN 7} TTOV TCTL1 TCTL2 TCTL3 TCTL4 TIE TSCR2{PR 0:3,TCRE 3,TOI 7} TFLG1 TFLG2{TOF 7} TC#@10*8+2:2 PACTL@20 PAFLG PACN3 PACN2 PACN1 PACN0 MCCTL MCFLG ICPAR DLYCT ICOVW ICSYS TIMTST@2D PBCTL@30 PBFLG PA3H PA2H PA1H PA0H MCCNT:2 TC#H@38*4+2:2
ATD0!@80+20/1 ATDCTL0@0 ATDCTL1 ATDCTL2{ASCIF 0,ASCIE 1,ETRIGE 2,AWAI 5,AFFC 6,ADPU 7} ATDCTL3 ATDCTL4{PRS 0:5,SMP 5:2,SRES8 7} ATDCTL5 ATDSTAT0 ATDTEST0@8 ATDTEST1 ATDSTAT1@B ATDDIEN@D PORTAD@F ATDDR#@10*8+2:2
PWM@A0+28/1 PWME@0 PWMPOL PWMCLK PWMPRCLK PWMCAE PWMCTL PWMTST PWMPRSC PWMSCLA PWMSCLB PWMSCNTA PWMSCNTB PWMCNT#@C*8+1 PWMPER#@14*8+1 PWMDTY#@1C*8+1 PWMSDN@24
SCI0!@C8+8/1 SCIBDH@0 SCIBDL SCICR1{PT 0,PE 1,ILT 2,WAKE 3,M 4,RSRC 5,SCISWAI 6,LOOPS 7} SCICR2{SBK 0,RWU 1,RE 2,TE 3,ILIE 4,RIE 5,TCIE 6,TIE 7} SCISR1{PF 0,FE 1,NF 2,OR 3,IDLE 4,RDRF 5,TC 6,TDRE 7} SCISR2 SCIDRH SCIDRL
SCI1=SCI0@D0
SPI0!@D8+8/1 SPICR1@0{LSBFE 0,SSOE 1,CPHA 2,CPOL 3,MSTR 4,SPTIE 5,SPE 6,SPIE 7} SPICR2 SPIBR SPISR{MODF 4,SPTEF 5,SPIF 7} SPIDR@5
IIC@E0+8/1 IBAD@0 IBFD IBCR{IBSWAI 0,RSTA 2,TXAK 3,TX 4,MS 5,IBIE 6,IBEN 7} IBSR{RXAK 0,IBIF 1,SRW 2,IBAL 4,IBB 5,IAAS 6,TCF 7} IBDR
BDLC@E8+8/1 DLCBCR1@0 DLCBSVR DLCBCR2 DLCBDR DLCBARD DLCBRSR DLCSCR DLCBSTAT
SPI1=SPI0@F0
SPI2=SPI0@F8
FLASH@100+10/1 FCLKDIV@0 FSEC FTSTMOD FCNFG FPROT FSTAT{BLANK 2,ACCERR 4,PVIOL 5,CCIF 6,CBEIF 7} FCMD FADDRHI@8 FADDRLO FDATAHI FDATALO
EEPROM@110+10/1 ECLKDIV@0 ECNFG@3 EPROT ESTAT{BLANK 2,ACCERR 4,PVIOL 5,CCIF 6,CBEIF 7} ECMD EADDRHI@8 EADDRLO EDATAHI EDATALO
ATD1=ATD0@120
CAN0!@140+40/1 CANCTL0@0{INITRQ 0,SLPRQ 1,WUPE 2,TIME 3,SYNCH 4,CSWAI 5,RXACT 6,RXFRM 7} CANCTL1{INITAK 0,SLPAK 1,WUPM 2,LISTEN 4,LOOPB 5,CLKSRC 6,CANE 7} CANBTR0 CANBTR1 CANRFLG{RXF 0,OVRIF 1,TSTAT 2:2,RSTAT 4:2,CSCIF 6,WUPIF 7} CANRIER CANTFLG{TXE 0:3} CANTIER CANTARQ CANTAAK CANTBSEL CANIDAC CANRXERR@E CANTXERR CANIDAR#@10*4+1 CANIDMR#@14*4+1 CANIDAR4@18 CANIDAR5 CANIDAR6 CANIDAR7 CANIDMR4 CANIDMR5 CANIDMR6 CANIDMR7 CANRXFG@20:16 CANTXFG@30:16
CAN1=CAN0@180
CAN2=CAN0@1C0
CAN3=CAN0@200
PIM@240+40/1 PTT@0 PTIT DDRT RDRT PERT PPST PTS@8 PTIS DDRS RDRS PERS PPSS WOMS PTM@10 PTIM DDRM RDRM PERM PPSM WOMM MODRR PTP@18 PTIP DDRP RDRP PERP PPSP PIEP PIFP PTH@20 PTIH DDRH RDRH PERH PPSH PIEH PIFH PTJ@28 PTIJ DDRJ RDRJ PERJ PPSJ PIEJ PIFJ
CAN4=CAN0@280`;

/** Interrupts of the MC9S12D family, from the reset vector down. */
const S12_IRQ = ' RESET CLOCK_MONITOR COP UNIMPLEMENTED SWI XIRQ IRQ RTI TC0 TC1 TC2 TC3 TC4 TC5 TC6 TC7 TOF PAOVF PAI SPI0 SCI0 SCI1 ATD0 ATD1 PORTJ PORTH MCCNT PBOVF PLL_LOCK SELF_CLOCK BDLC IIC SPI1 SPI2 EEPROM FLASH CAN0_WAKE CAN0_ERR CAN0_RX CAN0_TX CAN1_WAKE CAN1_ERR CAN1_RX CAN1_TX CAN2_WAKE CAN2_ERR CAN2_RX CAN2_TX CAN3_WAKE CAN3_ERR CAN3_RX CAN3_TX CAN4_WAKE CAN4_ERR CAN4_RX CAN4_TX PORTP PWM_SHUTDOWN';

const MAPS: Record<string, { title: string; cpu: string[]; text: string; irq?: string }> = {
  'cortex-m': { title: 'ARM Cortex-M system block', cpu: ['arm'], text: CORTEX_M }, pc: { title: 'PC (x86 chipset)', cpu: ['x86'], text: PC },
  gba: { title: 'Game Boy Advance', cpu: ['arm'], text: GBA }, nds: { title: 'Nintendo DS', cpu: ['arm'], text: NDS }, psx: { title: 'PlayStation', cpu: ['mips'], text: PSX }, n64: { title: 'Nintendo 64', cpu: ['mips'], text: N64 },
  megadrive: { title: 'Mega Drive / Genesis', cpu: ['68000'], text: MEGADRIVE }, nes: { title: 'NES / Famicom', cpu: ['6502'], text: NES }, gamecube: { title: 'GameCube / Wii', cpu: ['powerpc'], text: GAMECUBE }, amiga: { title: 'Amiga', cpu: ['68000'], text: AMIGA },
  hcs12: { title: 'Freescale MC9S12 registers', cpu: ['hcs12'], text: HCS12, irq: S12_IRQ }, mcs51: { title: '8051 registers', cpu: ['8051'], text: MCS51 },
};
const made = new Map<string, Chip>();
export const machineNames = () => Object.entries(MAPS).map(([id, m]) => ({ id, title: m.title, cpu: m.cpu }));
export function machine(id: string): Chip | null { const m = MAPS[id]; if (!m) return null; let c = made.get(id); if (!c) made.set(id, (c = map(id, m.title, m.cpu, m.text, Object.fromEntries((m.irq ?? '').split(' ').filter(Boolean).map((n, i) => [i, n]))))); return c; }
/** Machine a program was written for, when its format says it. */
export function machineOf(format: string, lang: string): string | null {
  if (/^GBA/.test(format)) return 'gba'; if (/NDS|Nintendo DS/i.test(format)) return 'nds'; if (/^PS-X/.test(format)) return 'psx'; if (/^N64/.test(format)) return 'n64'; if (/Mega Drive/.test(format)) return 'megadrive'; if (/NES/i.test(format)) return 'nes'; if (/DOL|GameCube/i.test(format)) return 'gamecube'; if (/Amiga/.test(format)) return 'amiga';
  if (/^(8051|80251|80390)/.test(lang)) return 'mcs51'; if (/^HCS-?12/.test(lang)) return 'hcs12';
  return /^x86/.test(lang) ? 'pc' : /^ARM:.*(Cortex|v8-m)/.test(lang) ? 'cortex-m' : null;
}
/** Physical address behind a window of the processor (MIPS KSEG0/1, PowerPC consoles, 68000 address bus). */
export function physical(addr: bigint, id: string | null, lang: string): bigint {
  if (/^MIPS/.test(lang)) { const a = BigInt.asUintN(32, addr); return a >= 0x80000000n && a < 0xc0000000n ? a & 0x1fffffffn : a; }
  if (id === 'gamecube') return addr >= 0x80000000n && addr < 0xd0000000n ? addr & 0x0fffffffn : addr;
  if (id === 'megadrive' || id === 'amiga') return addr & 0xffffffn;
  // Extended addresses of the HCS12: the page 0x3D holds the registers and the memory
  if (id === 'hcs12' && addr >= 0xf4000n && addr < 0xf8000n) return addr & 0x3fffn;
  return addr;
}
