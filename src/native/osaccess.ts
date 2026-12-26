// How a program reaches the hardware through its system: device memory mapped, interrupts, PCI, DMA, requests to a driver,
// serial ports, USB… Windows and Linux drivers, macOS extensions and ordinary programs, from the functions they import.
import type { Program } from './program.ts';
import { XK, type Analysis } from './analyze.ts';
import { demangle } from './demangle.ts';

type Rule = [RegExp, string];
/** Functions of the Windows kernel. */
const NT: Rule[] = [
  [/^(MmMapIoSpace(Ex)?|MmMapVideoDisplay|MmUnmapIoSpace|HalTranslateBusAddress)$/, 'device memory mapped'],
  [/^(MmCopyMemory|MmGetPhysicalAddress|MmGetPhysicalMemoryRanges(Ex2?)?|MmGetVirtualForPhysical|MmMapMemoryDumpMdl)$/, 'physical memory'],
  [/^(READ|WRITE)_PORT_/, 'I/O ports'], [/^(READ|WRITE)_REGISTER_/, 'device registers'],
  [/^(Hal(Get|Set)BusData(ByOffset)?|HalAssignSlotResources)$/, 'PCI configuration'],
  [/^(Io(Connect|Disconnect|ReportActive|ReportInactive)Interrupt(Ex)?|KeSynchronizeExecution|HalGetInterruptVector|Hal(Enable|Disable)SystemInterrupt)$/, 'interrupts'],
  [/^(IoGetDmaAdapter|HalGetAdapter|HalAllocateCommonBuffer|IoMapTransfer|IoFlushAdapterBuffers|MmAllocateContiguous(Memory|NodeMemory)\w*|KeFlushIoBuffers)$/, 'copies without the processor (DMA)'],
  [/^((Ex|Hal)(Get|Set)(Firmware)?Environment(Variable)\w*|(Zw|Nt)(Query|Set)SystemEnvironmentValue(Ex)?)$/, 'firmware variables (UEFI)'],
  [/^(AuxKlib|Ex)(Get|Enumerate)SystemFirmwareTables?$/, 'firmware tables (ACPI, SMBIOS)'],
  [/^(KeIpiGenericCall|KeSetTargetProcessorDpc(Ex)?|KeSetSystem(Group)?AffinityThread(Ex)?)$/, 'code run on a chosen processor'],
  [/^(HalReturnToFirmware|(Nt|Zw)ShutdownSystem|KeBugCheck(Ex)?|PoSetSystemState|PoShutdownBugCheck)$/, 'restart, power off or stop of the system'],
  [/^(PoRequestPowerIrp|PoFx\w+|PoRegisterPowerSettingCallback|PoSetPowerState)$/, 'power'],
  [/^(USBD_\w+|WdfUsb\w+)$/, 'USB'], [/^(HidRegisterMinidriver|HidP_\w+|HidD_\w+)$/, 'keyboards, mice and controllers (HID)'],
  [/^(VideoPort(?!DebugPrint|MoveMemory|ZeroMemory)\w+|DxgkInitialize\w*)$/, 'display'], [/^(StorPort\w+|ScsiPort\w+)$/, 'disk controller'], [/^(NdisM\w+|NdisMRegister\w+)$/, 'network card'], [/^(PcNewMiniport|PcRegisterSubdevice|PcNew\w+)$/, 'sound'],
];
/** Windows programs. */
const WIN: Rule[] = [
  [/^(Nt|Zw)?DeviceIoControl(File)?$/, 'requests to a driver'], [/^(SetupDi\w+|CM_\w+)$/, 'list of the devices'],
  [/^(WinUsb_\w+|libusb_\w+|usb_(control|bulk|interrupt)\w*)$/, 'USB'], [/^(HidD_\w+|HidP_\w+|hid_(open|read|write|send|get|enumerate)\w*|RegisterRawInputDevices|GetRawInputData)$/, 'keyboards, mice and controllers (HID)'],
  [/^((Get|Set)CommState|SetCommTimeouts|SetupComm|PurgeComm|EscapeCommFunction|SetCommMask|WaitCommEvent|ClearCommError|GetCommModemStatus|BuildCommDCB\w*)$/, 'serial port'],
  [/^(Get|Enum)SystemFirmwareTables?$/, 'firmware tables (ACPI, SMBIOS)'], [/^(Get|Set)FirmwareEnvironmentVariable\w*$/, 'firmware variables (UEFI)'],
  [/^(Inp(32|out32)?|Out32|inp(outb?|w|d)?|_inp[wd]?|_outp[wd]?|DlPort(Read|Write)Port\w+|(Read|Write)IoPort\w+|(Rd|Wr)msr\w*|(Read|Write)PciConfig\w+|MapPhysToLin)$/, 'I/O ports, MSRs or memory through a helper driver'],
  [/^(NtShutdownSystem|InitiateSystemShutdown\w*|InitiateShutdown\w*|ExitWindowsEx|SetSuspendState)$/, 'restart, power off or stop of the system'],
  [/^(Bluetooth\w+|BthEnum\w*)$/, 'Bluetooth'], [/^Wlan\w+$/, 'Wi-Fi'], [/^(capCreateCaptureWindow[AW]|MFEnumDeviceSources|MFCreateDeviceSource)$/, 'camera'], [/^(waveIn\w+|waveOut\w+|midi(In|Out)\w+)$/, 'sound'], [/^SCard\w+$/, 'smart card'], [/^(Tbsi_\w+|Tbsip_\w+)$/, 'security chip (TPM)'],
];
/** Linux kernel modules. */
const LINUX: Rule[] = [
  [/^((devm_|pci_|pcim_|of_|acpi_os_|memremap|arch_)?io(re)?map\w*|devm_platform_\w*ioremap\w*|memremap|devm_memremap|memunmap|iounmap|pcim?_iomap\w*|pcim?_iounmap\w*)$/, 'device memory mapped'],
  [/^(io(read|write)(8|16|32|64)\w*|(raw_)?(in|out)s?[bwl]|__raw_(read|write)\w+|logic_(in|out)\w+)$/, 'device registers'],
  [/^((devm_)?request_(threaded_|any_context_|percpu_)?irq\w*|__request_percpu_irq|(devm_)?free_irq|pci_(alloc_irq|enable_msi|free_irq)\w*|(enable|disable)_irq\w*|irq_set_\w+|platform_get_irq\w*)$/, 'interrupts'],
  [/^(pci_(bus_)?(read|write)_config_\w+|pcie?_capability_\w+|pcim?_enable_device\w*|pci_set_master|pcim?_request_\w*regions?\w*|__pci_register_driver|pci_get_\w+|pci_find_\w+|pci_reset_\w+)$/, 'PCI'],
  [/^(dmam?_(alloc|free|map|unmap|sync|pool|set)\w*|dma_\w*mask\w*|__?dma_request_\w+|dma_request_chan\w*|dma_release_channel)$/, 'copies without the processor (DMA)'],
  [/^(__(devm_)?request_region|__(devm_)?release_region|request_resource|release_resource)$/, 'I/O regions reserved'],
  [/^usb_\w+$/, 'USB'], [/^(__)?(devm_)?i2c_\w+$/, 'I²C bus'], [/^(__)?(devm_)?spi_\w+$/, 'SPI bus'], [/^(__)?(devm_)?gpio[d]?_\w+$/, 'pins'], [/^(devm_)?(clk|of_clk|reset_control)_\w+$/, 'clocks and reset'], [/^(devm_)?(regulator|power_supply|pm_runtime|__pm_runtime)_\w+$/, 'power'], [/^(__)?(devm_)?regmap_\w+$/, 'device registers (regmap)'], [/^(__)?(devm_)?pwm_\w+$/, 'timer'],
  [/^(hid_\w+|__hid_register_driver|input_(event|register|allocate|set)\w*)$/, 'keyboards, mice and controllers (HID)'], [/^(uart_\w+|tty_\w+|serial8250_\w+)$/, 'serial port'], [/^(mdio\w+|phy_\w+|register_netdev(ice)?|alloc_etherdev\w*)$/, 'network card'], [/^(drm_\w+|register_framebuffer)$/, 'display'], [/^(snd_\w+)$/, 'sound'], [/^(ata_\w+|scsi_\w+|nvme_\w+|mmc_\w+|sdhci_\w+)$/, 'disk controller'],
  [/^((rd|wr)msr\w*|x86_match_cpu|native_(read|write)_\w+)$/, 'processor registers'], [/^(on_each_cpu\w*|smp_call_\w+|stop_machine\w*|work_on_cpu\w*)$/, 'code run on a chosen processor'], [/^(kernel_restart|machine_(restart|power_off|halt)|emergency_restart|orderly_(poweroff|reboot)|kernel_power_off|panic|_?panic)$/, 'restart, power off or stop of the system'], [/^(efivar\w*|efi_\w+)$/, 'firmware variables (UEFI)'], [/^(acpi_(?!os_)\w+)$/, 'firmware tables (ACPI, SMBIOS)'], [/^(request_firmware\w*|firmware_request\w*|release_firmware)$/, 'firmware sent to a device'],
];
/** Unix programs. */
const UNIX: Rule[] = [
  [/^ioctl$/, 'requests to a driver'], [/^(iopl|ioperm)$/, 'I/O ports'], [/^(libusb_\w+|usb_(control|bulk|interrupt|open|claim)\w*)$/, 'USB'], [/^(hid_(open|read|write|send|get|enumerate)\w*|libevdev_\w+)$/, 'keyboards, mice and controllers (HID)'],
  [/^(tc[gs]etattr|cf(set|get)[io]?speed|tcflush|tcdrain|tcsendbreak)$/, 'terminal or serial port'], [/^(reboot|reboot3)$/, 'restart, power off or stop of the system'], [/^(gpiod_\w+|wiringPi\w*|digital(Read|Write)|bcm2835_\w+)$/, 'pins'], [/^(i2c_smbus_\w+|wiringPiI2C\w*)$/, 'I²C bus'], [/^(hci_\w+|bt_\w+|sdp_\w+)$/, 'Bluetooth'], [/^(snd_pcm_\w+)$/, 'sound'], [/^(Tss2_\w+|Tspi_\w+|Esys_\w+)$/, 'security chip (TPM)'], [/^(SCard\w+)$/, 'smart card'],
  [/^(IOService\w+|IOConnect\w+|IORegistry\w+|IOIterator\w+|IOObject\w+|IOMasterPort|IOMainPort|IOBSDNameMatching|IOHID\w+|IOUSB\w+|IOPM\w+)$/, 'devices through IOKit'], [/^(CBCentralManager|CBPeripheral\w*|_OBJC_CLASS_\$_CB\w+)$/, 'Bluetooth'], [/^(AVCapture\w+|_OBJC_CLASS_\$_AVCapture\w+)$/, 'camera and microphone'], [/^(sysctlbyname|sysctl)$/, 'system and processor information'],
];
/** macOS kernel extensions, by the class of the method. */
const KEXT: Rule[] = [[/^IOPCIDevice::/, 'PCI'], [/^(IOMemoryDescriptor::map|IOMemoryMap::|IODeviceMemory::|IOPCIDevice::mapDevice)/, 'device memory mapped'], [/^(IO(Filter)?InterruptEventSource::|IOInterrupt\w+::)/, 'interrupts'], [/^(IOBufferMemoryDescriptor::|IODMACommand::)/, 'copies without the processor (DMA)'], [/^(IOUSB\w*::)/, 'USB'], [/^IOHID\w*::/, 'keyboards, mice and controllers (HID)'], [/^(ml_(phys|io)_(read|write)\w*|IOMapPages|IOMappedRead\w*|IOMappedWrite\w*)/, 'device registers'], [/^(PEHaltRestart|IOPlatformExpert::)/, 'restart, power off or stop of the system']];

export interface Reach { what: string; names: Map<string, number>; from: Set<number> }
/** What the program asks its system to do with the hardware, and which of its functions ask. */
export function throughSystem(p: Program, an: Analysis): Reach[] {
  const kernel = p.system, win = p.os === 'windows', mac = p.os === 'macos' || p.os === 'ios', rules = win ? (kernel ? NT : WIN) : kernel ? (mac ? [...KEXT, ...UNIX] : LINUX) : p.os === 'baremetal' || p.os === 'efi' ? [] : UNIX, out = new Map<string, Reach>();
  if (!rules.length) return [];
  const targets = new Map<number, [string, string]>();
  for (const m of p.imports) {
    const raw = m.name.replace(/^__imp_/, '').replace(/@\d+$/, ''), n = mac && kernel ? demangle(m.name) ?? raw : raw.replace(/^_(?=IO|_?OBJC)/, ''), r = rules.find(([re]) => re.test(n)); if (!r) continue;
    const e = out.get(r[1]) ?? { what: r[1], names: new Map<string, number>(), from: new Set<number>() }; e.names.set(n.replace(/\(.*$/, ''), e.names.get(n) ?? 0); out.set(r[1], e);
    if (m.addr) targets.set(m.addr, [r[1], n.replace(/\(.*$/, '')]);
    for (const s of p.byName.has(m.name) ? [p.byName.get(m.name)!] : []) targets.set(s, [r[1], n.replace(/\(.*$/, '')]);
  }
  // Stubs that only jump to the import count as the import
  for (let more = true; more;) { more = false; for (const g of an.list) if (g.thunk !== undefined && !targets.has(g.addr) && targets.has(g.thunk)) { targets.set(g.addr, targets.get(g.thunk)!); more = true; } }
  for (const [a, [what, name]] of targets) for (const r of an.xrefs.toRange(a)) {
    if (r.kind !== XK.CALL && r.kind !== XK.JUMP) continue; const g = an.containing(r.from); if (!g || targets.has(g.addr)) continue;
    const e = out.get(what)!; e.names.set(name, (e.names.get(name) ?? 0) + 1); e.from.add(g.addr);
  }
  return [...out.values()].sort((x, y) => y.from.size - x.from.size || y.names.size - x.names.size);
}
