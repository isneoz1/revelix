// What the hardware scan means: the role of each peripheral, the facts worth telling (flash unlocked, watchdog started,
// vector table moved, debugger looked for…), a register found by its name, and every access told in plain words.
import type { Program } from './program.ts';
import type { Analysis } from './analyze.ts';
import { bare, classify, cName, nameOf, wording, type Access, type Named, type Names, type Scan } from './hardware.ts';
import { effect, type Special } from './privileged.ts';
import { locate, type Chip, type Field, type Register } from './chips.ts';
import type { HardwareView } from './hwview.ts';

const hex = (v: number | bigint) => '0x' + v.toString(16);

// ───── Roles ─────
const ROLES: [RegExp, string][] = [
  [/^(AES|XTS_?AES|XTSAES|SAES|RADIOAES|ECB|CCM$|AAR|CRYP|CRYPTO|CC_?HOST|CRYPTOCELL|CRYPTOACC|SHA\d*$|HASH|HMAC|RSA|ECC$|ECDSA|PKA|DS$|DCP|LTC|BEE|KMU|FLASH_ENCRYPTION|ICM$|CAU|MMCAU|LP_HUK|DES\d*$|GCM|CE$)/, 'cryptography'],
  [/^(RNG|TRNG|RANDOM)/, 'random numbers'],
  [/^(IWDG|WWDG|WWDGT|FWDGT|WDT|RSWDT|WDOG|RTWDOG|EWM|WATCHDOG|LP_WDT|WWDT|DMT|COP)/, 'watchdog'],
  [/^(CRC|GPCRC|RFCRC|CRCCU|CRCSCAN|SCAN$)/, 'checksum'],
  [/^(MPY|MULTIPLIER|CORDIC|FMAC|LEA$|FFT|KPU|PPA$|PID\d|MATH)/, 'arithmetic'],
  [/^(FLASH(?!SIZE)|NVM|EEPROM|EE$|EFC|MSC|FTF|FLCTL|FMC$|FLASHC|EFUSE|OTP|OCOTP|FUSE|OB$|LOCK(_?BIT)?$|UICR|USERROW|FLASHCTRL|EEFC|FRAM|FRCTL|ROMC|SPIFLASH)/, 'program memory'],
  [/^(UID|FICR|SIGROW|CHIPID|DEVINFO|UDID|PACKAGE|DSU|FLASHSIZE|SYSINFO|CALIBRATION|TLV|PROFILE|DEVICE_ID|DEVID)/, 'chip identity and calibration'],
  [/^(DBGMCU|DEBUG|DBG$|COREDEBUG|DWT|ITM|FPB|TPIU|ETM|MTB|CORESIGHT|ASSIST_DEBUG|OCD|TRACE|CTRL_?AP|ROM_TABLE|H\d*$|BREAK|SBFLAG|TBMAN|USB_DEVICE_JTAG)/, 'debug'],
  [/^(MPU|SAU|IDAU|GTZC|SPU|PMS|APM|LP_APM|HP_APM|TEE|LP_TEE|ACL|BPROT|SMU|TZ|TRAM|ACCESSCTRL|FIREWALL|SYSMPU|PAC\d?$|SENSITIVE|CSU|AIPS|WCL|GLITCH|PROT$|FAULT$)/, 'protection'],
  [/^(CAN|FDCAN|MCAN|TWAI|C_CAN|BDLC|MSCAN)/, 'CAN bus'],
  [/^(USB|UOTG|UDP|UHP|UDPHS|OTG|USBHS|USBFS|UTMI|UCPD|VPLL_USB|USBD)/, 'USB'],
  [/^(ETH|EMAC|GMAC|ENET|MDIOS|FEC$)/, 'Ethernet'],
  [/^(RADIO|SUBGHZ|BTLE|BLE|WIFI|BB$|NRX|MODEM|AGC|FRC$|RAC$|BUFC|SYNTH|PROTIMER|RFSENSE|XCVR|ZLL|ANT$|GENFSK|RSIM|RFSYS|NFCT|CC\d*_RADIO|RF[A-Z]*CTRL)/, 'radio'],
  [/^(DMA|GPDMA|LPDMA|BDMA|MDMA|XDMAC|DMAC|UDMA|LDMA|EDMA|DMAMUX|DMA2D|GDMA|AHB_DMA|AXI_DMA|DW\d*$|PDC|GPIF)/, 'copies without the processor (DMA)'],
  [/^(RTC|RTCC|ERTC|BURTC|PRORTC|RTT|SRTC|SNVS|LP_TIMER|REAL-TIME|RTC_CNTL|AONCLK|TAMP|BURAM|BKP|BPR|BACKUP|BKMEM)/, 'real-time clock and backup'],
  [/^(USART|UART|LPUART|LEUART|EUART|EUSART|USCI_A|EUSCI_A|UARTE|UARTHS|SERIAL|SCI\d|DBGU|UHCI|IRCOM|LP_UART|SIFIVE_UART|SERCOM|USI|CIR|RMT|FLEXIO|SWPMI|SC\d?$|MLB)/, 'serial port'],
  [/^(SPI(?!NLOCK)|SPIM|SPIS|QSPI|QUADSPI|OCTOSPI|LPSPI|FLEXSPI|SSP|SSI|SMIF|USCI_B|EUSCI_B|MSSP|SQI|XIP|QMI|SIFIVE_SPI|SPI_DBI|IO_QSPI|PADS_QSPI)/, 'SPI bus'],
  [/^(I2C|LPI2C|TWI|TWIM|TWIS|TWIHS|IIC|I2C_MST|LP_I2C|RTC_I2C|SIFIVE_I2C|MDIO|SMB|CEC)/, 'I²C bus'],
  [/^(I2S|SAI|SSC|PDM|DFSDM|MDF|ADF|SPDIF|AUDIO|I2SC|DMIC|OWA|SOUND|APU|DCI$|LP_I2S)/, 'sound'],
  [/^(SDMMC|SDHC|SDIO|SDHOST|HSMCI|USDHC|SMHC|MMC$|EMMC|SMD|SLC$|SLCHOST|HINF|DLYB)/, 'memory card'],
  [/^(LCD|LTDC|LCDIF|DSI|MIPI_DSI|GFX|PXP|TCON|TVE|VGA|GPU|PALETTE|VRAM|OAM|SLCD|JPEG|HSTX|PARL_IO|PSSI)/, 'display'],
  [/^(DCMI|ISI|CSI|MIPI_CSI|ISP|DVP|CSIC|TVD)/, 'camera'],
  [/^(FSMC|FMC_|EXMC|XMC|SEMC|EBI|SDRAMC|MPDDRC|SMC|PMP|FB$|EXTMEM|MEBI|MEMORY_CONTROL|MEMORY_MODE|CART_|BSC$|EXPANSION)/, 'external memory'],
  [/^(ADC|SAADC|AFEC|IADC|ADCA|ADCB|ATD|SDADC|DAC|VDAC|IDAC|DACC|DACA|DACB|CTDAC|AC$|AC\d|ACC$|ACMP|CMP|COMP|OPAMP|VREF|VOLTAGE_REF|LPCOMP|ACA|ACB|SAR$|PASS|CTBM|CSD|CSEN|TSC|TSI|TOUCH|PTC|CTMU|CAPACITIVE|SHARED_REF|REF_A|APB_SARADC|SENS$|TEMP|TSENS|TEMPMON|OPERATIONAL|ECOMP|SAC\d|VCMP|GPADC|LRADC|TPADC|THC|LP_ADC|LP_TOUCH|LP_TSENS|PVT|AMUXCP|ZCD|DTS|HLVD|LOW_VOLTAGE|COMPARATOR|LESENSE|ANCFG|SR_LATCH)/, 'analog'],
  [/^(TIM|TIMER|TC\d|TC$|TCC|TCD|TCA|TCB|TCE|TCF|TMR|LPTIM|LETIMER|WTIMER|LPTMR|FTM|TPM\d*$|PWM|CT\d+B\d|AT\d$|FAULTC|MCPWM|LEDC|HRTIM|GPT|QTMR|PIT|PCNT|PDEC|QDEC|QEI|ENC\d|TIMG|SYSTIMER|HSTIMER|CCP|ECCP|PCA\d*$|SMT|IC\d|OC\d|ICAP|OCMP|HPET|PDB|CTIMER|CRYOTIMER|RIT|TCPWM|TA\d|TB\d|TU\d|PSMC|COG\d|SIFIVE_PWM|FRC_TIMER|AWEX|HIRES|WEX|TICKS|NCO|CWG|CMT|SCCP|MCCP|SPP|PTG|MODULATOR)/, 'timer'],
  [/^(RCC|RCU|CRM|CCM|CCU|CMU|GCLK|MCLK|SCG|MCG|OSC|OSCCTRL|OSCILLATOR|XOSC|ROSC|HFXO|LFXO|HFRCO|LFRCO|ULFRCO|FSRCO|PLL|DPLL|CLK|CLOCK|CLOCKS|PRCI|CRS|SYSCTL|CLKCTRL|SYSTEM_CLOCK|UCS|DFLL|PMC$|PM$|RCM|RSTC|RST|RESET|RESETS|RSTCTRL|RMU|SRC$|XTALOSC|PCR$|PCC|CKCU|LP_CLKRST|HP_SYS_CLKRST|CS$|FREQM|SCKC|MODULE_DISABLE|PSM$|CLC|CRG|RPCLK|VREG_AND_CHIP|PR$|LP_AON_CLKRST|MODEM_CLKRST|REFI|REFO|RC$|SRSS)/, 'clocks and reset'],
  [/^(PWR|PMU|PMM|PCM|PSS|POWER|SUPC|SMC_P|EMU|DCDC|VMC|REGULATORS|SLPCTRL|SLEEP|LLWU|BOD|SHDWC|PGC|GPC$|POWMAN|VBAT|DEEP_SLEEP|DSCON|DSWAKE|DSGPR|RTC_CNTL_PWR|LP_ANA|HIB|BATTERY|SUPPLY|VREQ|RFVBAT|WKUP|MVIO|PWC$|PAU$)/, 'power'],
  [/^(CPU|SCB|NVIC|SYSTICK|ICB|CLINT|PLIC|ECLIC|RISCV_PLIC|RISCV_CLINT|INTERRUPT|INTERRUPT_CORE|CPUINT|PMIC|AIC|INTC|INT$|INTPRI|EXTI|EIC|EXTINT|EXINT|LAPIC|IOAPIC|GPIOINT|HSEM|IPCC|IPC|MUTEX|APPMUTEX|MAILBOX|RDMAILBOX|SEMAILBOX|SWI\d*$|EGU|MU\d|SPINLOCK|LP_INTR|DPORT|MSGBOX|DSP_MSGBOX|RISC_V_MSGBOX|MWU|ATOMIC|ICC$|SYSEXC)/, 'processor and interrupts'],
  [/^(GPIO|FGPIO|PORT|VPORT|PIO|P\d+$|P[A-L]$|IOMUX|IO_MUX|IOMUXC|AFIO|IOCON|PINCON|PPS|PERIPHERAL_PIN|IO_BANK|PADS_BANK|HSIOM|SMARTIO|FPIOA|LP_IO|LP_GPIO|RTC_IO|GPIOTE|DIO|PMAP|CAPTIO|CHANGE_NOTIFICATION|SIFIVE_GPIO|KPP|KEYPAD|JOYPAD|LPGPIO|PCMSK|PIM$|DEDICATED_GPIO|SIO$|EXTSCANIF|PCINT|WII_GPIO|PARALLEL_SLAVE)/, 'pins'],
  [/^(SYSCFG|SYS_CFG|SCFG|RISCV_CFG|AXI|GPV|SOC_ETM|RI$|MCU$|XCL|FLEXRAM|MSEL|IOMMU|SIFIVE_CCACHE|BUS_MATRIX|SYS$|SYSTEM|SYSCTRL|SBS|SIM$|GPBR|GPR|MATRIX|HMATRIX|AXBS|BUSCTRL|PERI|SPECIAL_FUNCTION|SFR|IOMUXC_GPR|EVSYS|PRS|PPI|DPPIC|DCNF|RAMCFG|RAMCTL|RAMECC|CACHE|ICACHE|DCACHE|CMCC|MCM|HP_SYS|LP_SYS|LP_AON|LP_PERI|MODEM_SYSCON|SYSCON|APB_CTRL|CCL|XBAR|AOI|PCACHE)/, 'system configuration'],
];
/** PC and consoles: short names that mean something else there. */
const MACHINES: Record<string, Record<string, string>> = {
  pc: { BDA: 'BIOS data area', VIDEO_BIOS: 'BIOS', BIOS_SHADOW: 'BIOS', BIOS_FLASH: 'BIOS', PCI_ECAM: 'PCI configuration', MCHBAR: 'memory controller', DMIBAR: 'chipset', EPBAR: 'chipset', RCBA: 'chipset', TXT_PRIVATE: 'trusted execution (TXT)', TXT_PUBLIC: 'trusted execution (TXT)', VTD: 'IOMMU', TPM_TIS: 'security chip (TPM)' },
  psx: { SCRATCHPAD: 'fast memory', CDROM: 'disc', BIOS: 'BIOS', MDEC: 'video decoder', SPU: 'sound', GPU: 'display', JOYPAD: 'controllers', SERIAL: 'serial port', RAM_SIZE: 'external memory' },
  n64: { MI: 'processor and interrupts', VI: 'display', AI: 'sound', PI: 'cartridge', SI: 'controllers', RI: 'external memory', SP: 'graphics and sound processor', SP_PC: 'graphics and sound processor', SP_DMEM: 'graphics and sound processor', SP_IMEM: 'graphics and sound processor', DPC: 'display', DPS: 'display', PIF_ROM: 'start-up and copy protection', PIF_RAM: 'start-up and copy protection', CART_ROM: 'cartridge', CART_SAVE: 'cartridge' },
  megadrive: { 'Z#_RAM': 'sound processor', 'Z#_BANK': 'sound processor', 'Z#_CONTROL': 'sound processor', 'YM#': 'sound', IO: 'controllers', VDP: 'display', TMSS: 'license check (TMSS)', MEGA_CD: 'disc', CART_MAPPER: 'cartridge', 'SUPER_#X': 'add-on (32X)' },
  nes: { PPU: 'display', APU: 'sound', MAPPER: 'cartridge', CART_RAM: 'cartridge' },
  gamecube: { CP: 'display', PE: 'display', VI: 'display', GX_FIFO: 'display', DSP: 'sound', AI: 'sound', WII_AI: 'sound', DI: 'disc', WII_DI: 'disc', EXI: 'memory cards and network', WII_EXI: 'memory cards and network', SI: 'controllers', WII_SI: 'controllers', PI: 'processor and interrupts', MI: 'external memory', WII_IPC: 'calls to the Wii system (IOS)', LOCKED_CACHE: 'fast memory' },
  gba: { SOUND: 'sound', KEYPAD: 'controllers', SERIAL: 'serial port' }, nds: { CARD: 'cartridge', MATH: 'arithmetic', FIFO: 'processor and interrupts', WIFI: 'radio' },
  amiga: { CUSTOM: 'graphics, sound and disk chips', CIAA: 'timers, keyboard and ports', CIAB: 'timers, serial port and disk', AUTOCONFIG: 'expansion cards' },
};
const roles = new Map<string, string | undefined>();
/** What a peripheral is for, from its name; undefined when the name says nothing. */
export function role(name: string, machine?: string | null): string | undefined {
  const own = machine ? MACHINES[machine]?.[name.toUpperCase().replace(/\d+/g, '#')] ?? MACHINES[machine]?.[name.toUpperCase()] : undefined; if (own) return own;
  const n = name.toUpperCase().replace(/_(NS|S|SEC|S_CFGNS|NS_CFGNS)$/, '');
  if (!roles.has(n)) roles.set(n, ROLES.find(([re]) => re.test(n))?.[1]);
  return roles.get(n);
}

// ───── One access, in words ─────
/** The C statement an access amounts to: “RCC->CR |= 0x10000”, “PORTB = 0x20”, “reads EEDR”. */
export function statement(p: Program, name: string, a: Access): string {
  if (a.how === 'read') return `reads ${name}`;
  if (a.how === 'test') return `tests ${name}${a.mask !== undefined && a.mask !== (1n << BigInt(a.size * 8)) - 1n ? ` & ${hex(a.mask)}` : ''}${a.value !== undefined ? ` == ${hex(a.value)}` : ''}`;
  if (a.change) {
    const c = a.change, full = (1n << BigInt(a.size * 8)) - 1n, l: string[] = [];
    if (c.field || c.vary) { const v = c.field || c.vary; l.push(v === full ? `${name} = computed value` : `${name} = ${name} & ${hex(full & ~(c.field || 0n) & ~c.clear)} | computed bits ${hex(v)}`); if (c.set) l.push(`sets ${hex(c.set)}`); return l.join(', '); }
    if (c.set) l.push(`${name} |= ${hex(c.set)}`); if (c.clear) l.push(`${name} &= ~${hex(c.clear)}`); if (c.toggle) l.push(`${name} ^= ${hex(c.toggle)}`);
    return l.join(', ') || `${name} written back unchanged`;
  }
  if (a.value !== undefined) return `${name} = ${a.value < 10n ? a.value : hex(a.value)}`;
  return a.from !== undefined ? `${name} = value kept at ${hex(a.from)}` : `${name} = computed value`;
}

// ───── A register by its name ─────
const plain = (s: string) => s.toUpperCase().replace(/->|[.\s:-]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '');
export interface Found { space: string; addr: bigint; name: string; title: string; register: Register; peripheral: string; chip: Chip }
/** Registers that bear this name in the chip or the machine: “RCC->CR”, “RCC_CR”, “PORTB”, “STATUS”. */
export function find(v: HardwareView, query: string): Found[] {
  const n = v.names(); if (!n) return [];
  const q = plain(query), out: Found[] = [], lang = v.p.arch.lang, main = /^avr/.test(lang) ? 'mem' : /^(8051|80251|80390)/.test(lang) ? 'SFR' : /^PIC-1/.test(lang) ? 'DATA' : /^(PIC-24|dsPIC)/.test(lang) ? 'ram' : '';
  if (!q) return out;
  for (const c of [n.chip, n.machine]) {
    if (!c) continue;
    for (const b of c.peripherals) {
      const head = plain(b.name);
      for (const r of b.registers) {
        const names = r.name.split('/').map(plain); if (!names.some((x) => x === q || `${head}_${x}` === q)) continue;
        const a = b.base + r.off, ext = main === 'SFR' && a >= 0x10000, space = ext ? 'EXTMEM' : main, addr = BigInt(ext ? a - 0x10000 : a);
        if (out.some((x) => x.addr === addr && x.space === space)) continue;
        const named = nameOf(v.p, n, space || v.an.sleigh?.codeSpace.name || 'ram', addr, r.size);
        out.push({ space, addr, name: named?.place?.register ? cName(v.p, named) : `${b.name}->${r.name}`, title: role(b.name, n.machineId) ?? '', register: r, peripheral: b.name, chip: c });
      }
    }
    if (out.length) break;
  }
  return out;
}
/** Bits of a register, as “31–24 NAME”. */
export const bitList = (f: Field[]): string[] => [...f].sort((a, b) => b.lsb - a.lsb).map((x) => `${x.width > 1 ? `${x.lsb + x.width - 1}–${x.lsb}` : x.lsb} ${x.name}`);

// ───── Facts ─────
export interface Fact { what: string; detail: string; at: number; fn: number }
/** What a rule says: the fact, or the fact and a shorter detail than the statement. */
type Said = string | [string, string] | null;
type Seen = { a: Access; q: Named; name: string };
const v32 = (a: Access) => (a.value === undefined ? undefined : Number(a.value & 0xffffffffn));
/** A write that stores, or leaves, this bit set. */
const sets = (a: Access, bit: bigint) => a.how === 'write' && (((a.value ?? 0n) & bit) !== 0n || ((a.change?.set ?? 0n) & bit) !== 0n);
const clears = (a: Access, bit: bigint) => a.how === 'write' && ((a.value !== undefined && (a.value & bit) === 0n) || ((a.change?.clear ?? 0n) & bit) !== 0n);
/** [peripheral or register that matters, what it means for this access]; null when the access says nothing. */
const RULES: [RegExp, (x: Seen, p: Program) => Said][] = [
  // Program memory
  [/^FLASH(_NS|_S)?\.(KEYR\d?|NSKEYR|SECKEYR|PEKEYR|PRGKEYR|PDKEYR\d?|KEYR_NS)$/, (x) => (x.a.how !== 'write' ? null : `${/PEKEYR/.test(x.q.register) ? 'EEPROM and flash control' : 'flash memory'} unlocked for writing`)],
  [/^FLASH(_NS|_S)?\.(OPTKEYR|OPTKEYR\d|OBR_KEYR)$/, (x) => (x.a.how !== 'write' ? null : 'option bytes unlocked (read-out and write protection)')],
  [/^FLASH(_NS|_S)?\.(OPTCR\d?|OPTR|OBR|OPTSR_(CUR|PRG))$/, (x) => (x.a.how === 'write' ? 'option bytes changed' : 'option bytes read (read-out and write protection)')],
  [/^NVMC(_NS|_S)?\.CONFIG(NS)?$/, (x) => { const v = v32(x.a); return x.a.how !== 'write' || !v ? null : v & 2 ? 'flash memory opened for erasing' : 'flash memory opened for writing'; }],
  [/^NVMC(_NS|_S)?\.ERASEALL$/, (x) => (x.a.how === 'write' ? 'whole flash memory erased' : null)],
  [/^NVMCTRL(_SEC)?\.(CTRLA|CTRLB)$/, (x) => (x.a.how === 'write' ? 'flash memory command' : null)],
  [/^FTF[AEL]\.(FSTAT|FCCOB\w*)$/, (x) => (x.a.how === 'write' ? 'flash memory command' : null)],
  [/^FTF[AEL](_FLASHCONFIG)?\.FSEC$/, () => 'flash security byte read'],
  [/^(EFC\d?|EEFC\d?)\.(FCR|EEFC_FCR)$/, (x) => (x.a.how === 'write' ? 'flash memory command' : null)],
  [/(^|\.)(SPMCSR|SPMCR)$/, (x) => (x.a.how === 'write' ? 'program memory written by the program itself' : null)],
  [/(^|\.)EECR$/, (x) => (x.a.how === 'write' && (sets(x.a, 2n) || sets(x.a, 4n)) ? 'data EEPROM written' : null)],
  [/(^|\.)(EECON2|NVMCON2|NVMKEY|PMCON2)$/, (x) => (x.a.how === 'write' ? 'unlock sequence of the flash or EEPROM memory' : null)],
  [/(^|\.)FCTL[134]$/, (x) => (x.a.how === 'write' ? 'flash memory unlocked or driven' : null)],
  [/(^|\.)(FLKEY|FLSCL)$/, (x) => (x.a.how === 'write' ? 'flash memory unlock sequence' : null)],
  [/(^|\.)(FCMD|FLCR|FCTL)$/, (x) => (x.a.how === 'write' ? 'flash memory command' : null)],
  // Watchdog
  [/^(IWDG\d?|FWDGT)(_NS|_S)?\.(KR|CTL)$/, (x) => { const v = v32(x.a); return x.a.how !== 'write' ? null : v === 0xcccc ? 'watchdog started' : v === 0xaaaa ? 'watchdog reloaded' : v === 0x5555 ? 'watchdog settings unlocked' : 'watchdog key written'; }],
  [/^(WDT\d?|WDT\d?_NS|WDT\d?_S)\.TASKS_START$/, (x) => (x.a.how === 'write' ? 'watchdog started' : null)],
  [/(^|\.)WDTCTL$/, (x) => { const v = v32(x.a); return x.a.how !== 'write' || v === undefined ? null : v & 0x80 ? 'watchdog stopped' : (v & 0xff00) === 0x5a00 ? 'watchdog started or reloaded' : 'reset forced by a wrong watchdog key'; }],
  [/(^|\.)(WDTCSR|WDTCR)$/, (x) => (x.a.how !== 'write' ? null : sets(x.a, 8n) ? 'watchdog started, or opened for a change' : v32(x.a) === 0 ? 'watchdog stopped' : 'watchdog settings changed')],
  [/(^|\.)(WDTCON\d?|WDTCN|COPCTL|COP|COPCR)$/, (x) => (x.a.how === 'write' ? 'watchdog set or reloaded' : null)],
  [/^WDOG\d?(_S|_NS)?\.(UNLOCK|CNT|CS|STCTRLH|WCR)$/, (x) => (x.a.how === 'write' ? 'watchdog set or reloaded' : null)],
  // Processor
  [/^SCB\.VTOR$/, (x) => (x.a.how !== 'write' ? null : x.a.value === undefined ? 'vector table moved to a computed address' : `vector table moved to ${hex(x.a.value)}`)],
  [/^SCB\.AIRCR$/, (x) => { const v = v32(x.a); return x.a.how !== 'write' ? null : sets(x.a, 4n) ? ['chip reset by the program', 'SCB->AIRCR, SYSRESETREQ=1'] : v !== undefined && v & 1 ? ['processor reset by the program', 'SCB->AIRCR, VECTRESET=1'] : null; }],
  [/^SCB\.(CPACR|NSACR)$/, (x) => (x.a.how === 'write' && x.q.register === 'CPACR' ? (sets(x.a, 0xf00000n) ? 'floating-point unit enabled' : 'coprocessor access changed') : null)],
  [/^MPU(_NS)?\.(CTRL|MPU_CTRL)$/, (x) => (x.a.how !== 'write' ? null : sets(x.a, 1n) ? 'memory protection unit enabled' : clears(x.a, 1n) ? 'memory protection unit disabled' : 'memory protection unit set')],
  [/^SCB\.SCR$/, (x) => (sets(x.a, 4n) ? 'deep sleep selected' : null)],
  [/^SCB\.CCR$/, (x) => (sets(x.a, 0x10000n) || sets(x.a, 0x20000n) ? 'caches enabled' : null)],
  // Debugging
  [/^COREDEBUG\.DHCSR$/i, (x) => (x.a.how === 'write' ? 'processor debugging controlled by the program' : 'looks whether a debugger is connected')],
  [/^DBGMCU(_NS|_S)?\./, (x) => (x.a.how === 'write' ? 'debug settings changed' : /(?:IDCODE.*|IDC)$/.test(x.q.register) ? 'chip identity read' : null)],
  [/^UICR(_S|_NS)?\.(APPROTECT|SECUREAPPROTECT|ERASEPROTECT|RBPCONF|DEBUGCTRL)$/, (x) => (x.a.how === 'write' ? 'debug access protection written' : 'debug access protection read')],
  [/^CTRL_?AP(_NS|_S|_PERI_S)?\./, () => 'debug access port used'],
  // Identity
  [/^UID\./, (x) => (x.a.how === 'write' ? null : ['unique identifier of the chip read', 'UID'])],
  [/^FICR(_NS|_S)?\.(INFO_DEVICEID|DEVICEID|DEVICEADDR)/, (x) => (x.a.how === 'write' ? null : ['unique identifier of the chip read', x.name.replace(/\d+$/, '')])],
  [/^(CHIPID|DSU|DBGU)\.(CIDR|CHIPID_CIDR|DID)$/, () => 'chip identity read'],
  // Resets and protections of other makers
  [/(^|\.)(RSTCTRL\.SWRR|RST\.CTRL|RSTC\.CR|RSTC\.RSTC_CR|RSTSRC)$/, (x) => (x.a.how !== 'write' ? null : x.q.register === 'RSTSRC' ? (sets(x.a, 0x10n) ? 'chip reset by the program' : null) : 'chip reset by the program')],
  [/(^|\.)PMMCTL0$/, (x) => { const v = v32(x.a); return x.a.how === 'write' && v !== undefined && (v & 0xc) ? 'chip reset by the program' : null; }],
];

const BY_ROLE: [string, string][] = [['cryptography', 'hardware cryptography used'], ['random numbers', 'hardware random number generator used']];

/** What privileged instructions reveal, by what they touch. */
const CORE: [RegExp, (s: Special) => string | null][] = [
  [/^(LSTAR|STAR|SYSENTER_EIP|IA32_LSTAR|IA32_SYSENTER_EIP|stvec|mtvec|VBAR\w*|vbar_el\d|VBAR_EL\d|IDTR|IVPR|BTV|BIV|EBase|VECBASE|excvaddr|evpc|tvec|VTOR)/i, (s) => (s.dir !== 'write' ? null : /STAR|SYSENTER/i.test(s.key) ? 'entry point of the system calls set' : 'address of the exception handlers set')],
  [/^(CR3|satp|TTBR\w*|ttbr\w*|sptbr|EntryHi|PTBR)/i, (s) => (s.dir === 'write' ? 'page tables changed' : null)],
  [/^CR0/, (s) => (s.dir !== 'write' ? null : s.value && !/WP/.test(s.value) && /0x/.test(s.value) ? 'CR0 written without write protection (WP)' : 'CR0 written')],
  [/^CR4/, (s) => (s.dir === 'write' ? 'processor features switched (CR4)' : null)],
  [/EFER/, (s) => (s.dir === 'write' ? 'EFER written (long mode, NX, system calls)' : null)],
];
export function facts(p: Program, an: Analysis, n: Names | null, s: Scan): Fact[] {
  const out: Fact[] = [], seen = new Set<string>(), add = (what: string, detail: string, at: number, fn: number) => { const k = `${what}|${detail}|${fn}`; if (!seen.has(k)) { seen.add(k); out.push({ what, detail, at, fn }); } };
  if (n) {
    for (const a of s.access) {
      const c = classify(p, n, a); if (c.kind === 'memory' || c.kind === 'unknown') continue;
      const q = 'named' in c ? c.named : nameOf(p, n, a.space, a.addr, a.size); if (!q?.place?.register) continue;
      const name = cName(p, q), id = `${q.peripheral}${q.peripheral ? '.' : ''}${q.register}`;
      for (const [re, f] of RULES) if (re.test(id)) { const t = f({ a, q, name }, p); if (Array.isArray(t)) add(t[0], t[1], a.at, a.fn); else if (t) { const w = wording(p, n, q, a, 60); add(t, `${statement(p, name, a)}${w && !/^KEY\w*=/.test(w) ? ` (${w})` : ''}`, a.at, a.fn); } break; }
    }
    const by = new Map<string, Map<number, { at: number; names: Set<string> }>>();
    for (const a of s.access) {
      if (a.how === 'test') continue; const c = classify(p, n, a); if (c.kind !== 'register') continue;
      const r = role(c.named.peripheral, n.machineId), t = BY_ROLE.find(([x]) => x === r); if (!t) continue;
      const m = by.get(t[1]) ?? new Map<number, { at: number; names: Set<string> }>(), e = m.get(a.fn) ?? { at: a.at, names: new Set<string>() }; e.names.add(c.named.peripheral); m.set(a.fn, e); by.set(t[1], m);
    }
    for (const [t, m] of by) for (const [fn, e] of m) add(t, [...e.names].join(', '), e.at, fn);
  }
  for (const x of s.special) for (const [re, f] of CORE) if (re.test(x.key)) { const t = f(x); if (t) add(t, effect(x), x.at, x.fn); break; }
  const secure = (k: string) => (/^GETSEC/.test(k) ? 'trusted execution instructions (TXT)' : /^PCONFIG/.test(k) ? 'memory encryption keys set' : 'calls the secure world');
  for (const x of s.special) if (x.kind === 'virtualization' || x.kind === 'secure world' || x.kind === 'enclave') add(x.kind === 'virtualization' ? 'virtualization instructions' : x.kind === 'enclave' ? 'enclave instructions' : secure(x.key), effect(x), x.at, x.fn);
  // Read-out protection words kept in the image itself
  if (n?.chip && /^lpc/i.test(n.chip.id)) { const a = p.toOff(0x2fcn), v = p.mapped(a) ? p.num(a, 4) : 0, t: Record<number, string> = { 0x12345678: 'CRP1', 0x87654321: 'CRP2', 0x43218765: 'CRP3' }; if (t[v]) add('read-out protection set in the image', `${t[v]} at 0x2fc`, a, a); }
  void an; return out;
}

// ───── Peripherals ─────
export interface Use { name: string; role?: string; registers: Map<string, { addr: bigint; space: string; read: number; write: number; test: number }>; functions: Set<number>; unknown: number }
/** Registers used, by peripheral, the most used first. */
export function peripherals(p: Program, n: Names, l: Access[]): { list: Use[]; unknown: Map<string, Access[]> } {
  const by = new Map<string, Use>(), unknown = new Map<string, Access[]>();
  for (const a of l) {
    const c = classify(p, n, a);
    if (c.kind !== 'register') { if (c.kind === 'unknown') { const k = `${a.space}:${a.addr}`, o = unknown.get(k); if (o) o.push(a); else unknown.set(k, [a]); } continue; }
    const q = c.named, k = q.peripheral || '(registers)'; let u = by.get(k); if (!u) by.set(k, (u = { name: k, ...(role(q.peripheral, n.machineId) ? { role: role(q.peripheral, n.machineId) } : {}), registers: new Map(), functions: new Set(), unknown: 0 }));
    u.functions.add(a.fn); if (!q.place?.register) { u.unknown++; continue; }
    const r = cName(p, q), e = u.registers.get(r) ?? { addr: a.addr, space: a.space, read: 0, write: 0, test: 0 }; e[a.how]++; u.registers.set(r, e);
  }
  return { list: [...by.values()].sort((a, b) => b.functions.size - a.functions.size || b.registers.size - a.registers.size || a.name.localeCompare(b.name)), unknown };
}
/** 64 KiB blocks of the address space where a chip has peripherals. */
const blocks64 = new WeakMap<Chip, Set<number>>();
/** Is this address where peripherals live, rather than a constant or an address of data the scan took for one? */
export function hardwareArea(p: Program, n: Names, space: string, addr: bigint, size: number): boolean {
  if (space === 'io' || space === 'PORT') return true;
  const l = p.arch.lang; if (p.arch.bits <= 16 || /^(avr|PIC|dsPIC|TI_MSP430|HC|8051|80251|80390)/.test(l)) return true;
  if (size > 1 && addr % BigInt(size) !== 0n) return false;
  // A known chip: only next to the peripherals it has
  if (n.chip) { if (addr >= 1n << 40n) return false; let m = blocks64.get(n.chip); if (!m) { m = new Set(); for (const b of n.chip.peripherals) for (let k = Math.floor(b.base / 65536); k <= Math.floor((b.base + b.size - 1) / 65536) && m.size < 100_000; k++) m.add(k); blocks64.set(n.chip, m); } return m.has(Math.floor(Number(addr) / 65536)) || (addr >= 0xe0000000n && addr < 0xe0100000n && n.machineId === 'cortex-m'); }
  if (/^ARM:.*(Cortex|v8-m)/.test(l)) return (addr >= 0x40000000n && addr < 0x60000000n) || (addr >= 0xe0000000n && addr < 0xe0100000n);
  return addr > 0xfffn;
}
/** Nothing described here: which peripheral lies next to the address, when a chip is known. */
export const near = (n: Names, addr: bigint): string | undefined => { if (!n.chip || addr > 0xffffffffn) return undefined; const q = locate(n.chip, Number(addr)); return q && !q.register ? `${q.peripheral.name}+${hex(q.off)}` : undefined; };
export const isFirmware = bare;
