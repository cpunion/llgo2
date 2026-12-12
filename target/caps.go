package target

import "strings"

// Capability bits derived once from a target.Spec (synchronized 1:1 with
// llgo2::TargetCaps in backend/llvm/cshim_internal.h).
const (
	CapWasm           uint32 = 1 << 0
	CapEmbedded       uint32 = 1 << 1
	CapWindows        uint32 = 1 << 2
	CapDarwin         uint32 = 1 << 3
	CapLinux          uint32 = 1 << 4
	CapMachO          uint32 = 1 << 5
	CapELF            uint32 = 1 << 6
	CapAArch64        uint32 = 1 << 7
	CapX86_64         uint32 = 1 << 8
	CapX86_32         uint32 = 1 << 9
	CapDwarfEH        uint32 = 1 << 10
	CapSysVAmd64      uint32 = 1 << 11
	CapPreserveMostCC uint32 = 1 << 12
	CapNativeGoGC     uint32 = 1 << 13
)

// Info is the single canonical ABI, binary-format, and layout capability
// descriptor derived from a *target.Spec, shared by mir/lower, backend/wire,
// backend/tier0, backend/llvm, and driver.
type Info struct {
	PtrSize  int64
	WordSize int64
	I64Align int64
	Caps     uint32
}

// ComputeInfo computes canonical ABI and target capability metadata from spec.
func ComputeInfo(spec *Spec) Info {
	info := Info{
		PtrSize:  8,
		WordSize: 8,
		I64Align: 8,
	}
	if spec == nil {
		info.Caps = CapNativeGoGC
		return info
	}
	if spec.PointerSize > 0 {
		info.PtrSize = spec.PointerSize
	}
	if spec.GoWordSize > 0 {
		info.WordSize = spec.GoWordSize
	}
	triple := spec.Triple
	var caps uint32
	if strings.Contains(triple, "wasm") {
		caps |= CapWasm
	}
	if strings.Contains(triple, "none") ||
		strings.Contains(triple, "eabi") ||
		strings.Contains(triple, "xtensa") ||
		strings.Contains(triple, "riscv32") ||
		strings.Contains(triple, "thumb") {
		caps |= CapEmbedded
	}
	if strings.Contains(triple, "windows") {
		caps |= CapWindows
	}
	if strings.Contains(triple, "apple") ||
		strings.Contains(triple, "darwin") ||
		strings.Contains(triple, "macos") {
		caps |= CapDarwin | CapMachO
	}
	if strings.Contains(triple, "linux") {
		caps |= CapLinux
	}
	if (caps & (CapWasm | CapWindows | CapMachO)) == 0 {
		caps |= CapELF
	}
	if strings.Contains(triple, "aarch64") || strings.Contains(triple, "arm64") {
		caps |= CapAArch64
	}
	if strings.Contains(triple, "x86_64") || strings.Contains(triple, "amd64") {
		caps |= CapX86_64
	}
	if strings.HasPrefix(triple, "i386") || strings.HasPrefix(triple, "i486") ||
		strings.HasPrefix(triple, "i586") || strings.HasPrefix(triple, "i686") ||
		strings.HasPrefix(triple, "x86-") {
		caps |= CapX86_32
	}
	if (caps&CapWasm) == 0 && (caps&(CapDarwin|CapLinux)) != 0 && (caps&(CapAArch64|CapX86_64)) != 0 {
		caps |= CapDwarfEH
	}
	if (caps&CapX86_64) != 0 && (caps&CapWindows) == 0 {
		caps |= CapSysVAmd64
	}
	if (caps & (CapWasm | CapEmbedded)) == 0 {
		caps |= CapNativeGoGC
		if (caps & (CapAArch64 | CapX86_64)) != 0 {
			caps |= CapPreserveMostCC
		}
	}
	info.Caps = caps
	// Linux/ELF i386 SysV ABI aligns i64 to 4 bytes; all other supported targets
	// (64-bit, Windows MSVC i386, Wasm32, ARM32 EABI, RISC-V 32, Xtensa) align i64 to 8.
	if (caps&CapLinux) != 0 && info.PtrSize == 4 && (caps&CapX86_32) != 0 {
		info.I64Align = 4
	}
	return info
}

// TargetCaps returns the canonical bitmask of target capabilities for s.
func (s *Spec) TargetCaps() uint32 {
	if s == nil {
		return 0
	}
	return ComputeInfo(s).Caps
}

func (ti Info) WordAlign() int64 {
	if ti.WordSize == 8 && ti.I64Align < 8 {
		return ti.I64Align
	}
	return ti.WordSize
}

func (ti Info) IsWasm() bool            { return (ti.Caps & CapWasm) != 0 }
func (ti Info) IsEmbedded() bool        { return (ti.Caps & CapEmbedded) != 0 }
func (ti Info) IsWindows() bool         { return (ti.Caps & CapWindows) != 0 }
func (ti Info) IsDarwin() bool          { return (ti.Caps & CapDarwin) != 0 }
func (ti Info) IsLinux() bool           { return (ti.Caps & CapLinux) != 0 }
func (ti Info) IsMachO() bool           { return (ti.Caps & CapMachO) != 0 }
func (ti Info) IsELF() bool             { return (ti.Caps & CapELF) != 0 }
func (ti Info) IsAArch64() bool         { return (ti.Caps & CapAArch64) != 0 }
func (ti Info) IsX86_64() bool          { return (ti.Caps & CapX86_64) != 0 }
func (ti Info) IsX86_32() bool          { return (ti.Caps & CapX86_32) != 0 }
func (ti Info) UseDwarfEH() bool        { return (ti.Caps & CapDwarfEH) != 0 }
func (ti Info) IsSysVAmd64() bool       { return (ti.Caps & CapSysVAmd64) != 0 }
func (ti Info) UsePreserveMostCC() bool { return (ti.Caps & CapPreserveMostCC) != 0 }
func (ti Info) IsNativeGoGC() bool      { return (ti.Caps & CapNativeGoGC) != 0 }
func (ti Info) UseSwiftSelf() bool      { return !ti.IsWasm() && !ti.IsEmbedded() }
func (ti Info) UseRelMachO() bool       { return !ti.IsWasm() && ti.IsMachO() }
