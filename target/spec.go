// Package target defines the immutable target specification (Spec) shared
// across frontend layout, Unified HIR, Go-MIR passes, ABI lowering, and
// codegen backends (Tier-0 and LLVM 22).
package target

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// CABIKind identifies the platform native C calling convention / ABI family.
type CABIKind uint8

const (
	CABISysV      CABIKind = iota // Unix x86-64 / Linux / macOS x86-64 System V
	CABIAAPCS64                   // AArch64 AAPCS64 (Linux / Darwin)
	CABIWin64                     // Windows x86-64 / ARM64
	CABIWin32                     // Windows 386 (cdecl + stdcall)
	CABIWasmILP32                 // WebAssembly Memory32 (i32 physical ptr)
	CABIWasmLP64                  // WebAssembly Memory64 (i64 physical ptr)
	CABIEmbedded                  // Bare-metal / MCU EABI (ARM/RISC-V/Xtensa/AVR)
)

func (k CABIKind) String() string {
	switch k {
	case CABISysV:
		return "sysv"
	case CABIAAPCS64:
		return "aapcs64"
	case CABIWin64:
		return "win64"
	case CABIWin32:
		return "win32"
	case CABIWasmILP32:
		return "wasm-ilp32"
	case CABIWasmLP64:
		return "wasm-lp64"
	case CABIEmbedded:
		return "embedded-eabi"
	default:
		return "unknown"
	}
}

// WasmProfile identifies the WebAssembly Memory ABI x Host ABI profile.
type WasmProfile uint8

const (
	WasmNone WasmProfile = iota
	WasmJ32              // Memory32 + JavaScript host (GoJS or Emscripten)
	WasmJ64              // Memory64 + JavaScript host (Emscripten)
	WasmW32              // Memory32 + WASI Preview 1
)

func (p WasmProfile) String() string {
	switch p {
	case WasmNone:
		return ""
	case WasmJ32:
		return "j32"
	case WasmJ64:
		return "j64"
	case WasmW32:
		return "w32"
	default:
		return "unknown"
	}
}

// GCMode selects the target memory management / GC engine.
type GCMode uint8

const (
	GCGoGC   GCMode = iota // Concurrent hybrid-WB tri-color GoGC (Native default)
	GCLinear               // Exact linear-memory GC (Wasm default)
	GCTiny                 // Minimal bare-metal mark-sweep (Embedded default)
	GCBDWGC                // Conservative BDWGC compatibility mode
	GCNoGC                 // Disabled GC (-tags nogc)
)

func (m GCMode) String() string {
	switch m {
	case GCGoGC:
		return "gogc"
	case GCLinear:
		return "linear"
	case GCTiny:
		return "tiny"
	case GCBDWGC:
		return "bdwgc"
	case GCNoGC:
		return "nogc"
	default:
		return "unknown"
	}
}

// SchedMode selects the goroutine scheduling strategy.
type SchedMode uint8

const (
	SchedCoroMN        SchedMode = iota // M:N work-stealing over Go-MIR stackless coroutines
	SchedCoroWasm                       // Event-loop / WASI-threads Go-MIR stackless scheduler
	SchedCoroBaremetal                  // Interrupt/cooperative micro-scheduler for MCUs
	SchedOSThread                       // 1:1 OS thread fallback
)

func (m SchedMode) String() string {
	switch m {
	case SchedCoroMN:
		return "coro-mn"
	case SchedCoroWasm:
		return "coro-wasm"
	case SchedCoroBaremetal:
		return "coro-baremetal"
	case SchedOSThread:
		return "os-thread"
	default:
		return "unknown"
	}
}

// CWrapMode governs whether ordinary C calls are wrapped with enterC/exitC.
type CWrapMode uint8

const (
	CWrapSafeDefault CWrapMode = iota // Default lightweight enterC/exitC (unwrapped only for allowlist / //llgo:nonblocking)
	CWrapUnwrapped                    // Force raw native call (diagnostic/benchmark opt-in)
)

// Spec is the single immutable description of a compilation target.
type Spec struct {
	Name         string // Optional named profile (e.g. "esp32", "emscripten", "wasi")
	GOOS         string
	GOARCH       string
	Triple       string
	PointerSize  int64 // Physical machine pointer width in bytes (4 or 8)
	GoWordSize   int64 // Go int/uint/uintptr/pointer slot width in bytes (4 or 8; 8 on Wasm32)
	MaxAlign     int64 // Maximum natural alignment in bytes
	BigEndian    bool
	CABI         CABIKind
	WasmProfile  WasmProfile
	WasmProvider string // Optional Wasm host provider ("wasi", "emscripten", "gojs")
	DefaultGC    GCMode
	DefaultSched SchedMode
	DefaultCWrap CWrapMode
	Embedded     bool
	CPU          string
	Features     string
	BuildTags    []string
	Linker       string   // Optional linker override ("ld.lld", "wasm-ld", "emcc")
	LinkerScript string   // Optional resolved linker script path (.ld)
	CFlags       []string // Optional extra C flags from target JSON
	LDFlags      []string // Optional extra linker flags from target JSON
	ExtraFiles   []string // Optional resolved companion .c/.S files from target JSON
	Emulator     string   // Optional emulator command template ("{}" -> binary path)
	BinaryFormat       string   // Optional firmware image format ("esp32", "esp32c3", "esp32c6", "esp32s3", "uf2")
	UF2FamilyID        string   // Optional UF2 family ID (e.g. "0xe48bff56" for RP2040)
	StackSize          int64    // Optional default stack size in bytes
	WasmInitialMemory  uint64   // Optional Wasm initial linear memory bytes (64 KiB multiple)
	WasmMaxMemory      uint64   // Optional Wasm maximum linear memory bytes (64 KiB multiple)
	WasmStackSize      uint64   // Optional Wasm stack size bytes (16 B multiple)
	FlashMethod        string   // Optional board flash method ("command", "openocd", "msd", "bmp")
	FlashCommand       string   // Optional command template ({bin}/{hex}/{uf2}/{elf}/{zip}/{port}/{root})
	Flash1200BpsReset  bool     // Touch serial port at 1200bps before flashing
	MSDVolumeName      []string // Mounted USB mass-storage volume names for msd flash
	MSDFirmwareName    string   // Target filename on MSD volume (e.g. "firmware.uf2")
	RP2040BootPatch    bool     // Patch RP2040 stage-2 CRC32 bootloader header
	Serial             string   // Serial backend ("uart", "usb", "rtt", "none")
	SerialPorts        []string // USB VID:PID serial port matchers
	DebugServer        string   // Optional GDB/RSP debug server template
	GDB                []string // Candidate GDB binary names
	OpenOCDInterface   string   // OpenOCD interface config
	OpenOCDTransport   string   // OpenOCD transport ("swd", "jtag", ...)
	OpenOCDTarget      string   // OpenOCD target config
	OpenOCDCommands    []string // Extra OpenOCD init commands
	RTLib              string   // Runtime support library ("compiler-rt", "libgcc")
	LibC               string   // Target libc ("picolibc", "newlib-esp32", "wasi-libc", "darwin-libSystem")
	CodeModel          string   // LLVM code model ("default", "small", "medium", "large")
	RelocationModel    string   // LLVM relocation model ("static", "pic", "dynamic-no-pic")
	TargetABI          string   // Target ABI ("ilp32", "ilp32f", "lp64d", ...)
	SpecDir            string   // Directory of loaded JSON target spec, if any
}

// IsWindows reports whether the target runs on Windows (allowing stdcall.).
func (s *Spec) IsWindows() bool {
	return s != nil && s.GOOS == "windows"
}

// IsWasm reports whether the target compiles to WebAssembly.
func (s *Spec) IsWasm() bool {
	return s != nil && (s.GOARCH == "wasm" || s.WasmProfile != WasmNone)
}

// IsXtensa reports whether the target uses the Xtensa architecture (ESP32 / S2 / S3),
// which uses the optional Layer-2 LLVM 22 IR-handoff to Espressif esp-clang when
// host LLVM was built without the out-of-tree Xtensa backend.
func (s *Spec) IsXtensa() bool {
	return s != nil && strings.HasPrefix(s.Triple, "xtensa")
}

// IsWasm32WideGo reports whether physical pointers are 4 bytes while Go words
// and ordinary Go pointer slots remain 8 bytes (J32 / W32 profiles).
func (s *Spec) IsWasm32WideGo() bool {
	return s != nil && s.IsWasm() && s.PointerSize == 4 && s.GoWordSize == 8
}

// HasWideGoWord reports whether GoWordSize differs from PointerSize.
func (s *Spec) HasWideGoWord() bool {
	return s != nil && s.GoWordSize > s.PointerSize
}

// Fingerprint returns a stable hex digest identifying all ABI- and layout-
// relevant properties of the target spec for build and Unified HIR caching.
func (s *Spec) Fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "name=%s\ngoos=%s\ngoarch=%s\ntriple=%s\nptr=%d\nword=%d\nalign=%d\nbe=%v\ncabi=%s\nwasm=%s\nwprov=%s\ngc=%s\nsched=%s\ncwrap=%d\nemb=%v\ncpu=%s\nfeat=%s\ntags=%s\nld=%s\nlds=%s\ncf=%s\nldf=%s\n",
		s.Name, s.GOOS, s.GOARCH, s.Triple,
		s.PointerSize, s.GoWordSize, s.MaxAlign, s.BigEndian,
		s.CABI, s.WasmProfile, s.WasmProvider, s.DefaultGC, s.DefaultSched, s.DefaultCWrap,
		s.Embedded, s.CPU, s.Features, strings.Join(s.BuildTags, ","),
		s.Linker, s.LinkerScript, strings.Join(s.CFlags, " "), strings.Join(s.LDFlags, " "),
	)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Resolve builds a canonical Spec for a standard GOOS/GOARCH pair, a named
// built-in profile, or a TinyGo/llgo-compatible target JSON file/name (resolved
// via direct .json path or LLGO2_TARGETS_DIR).
func Resolve(goos, goarch, named string) (*Spec, error) {
	return ResolveWithDirs(goos, goarch, named)
}

func resolveGOOSArch(goos, goarch string) (*Spec, error) {
	if goos == "" || goarch == "" {
		return nil, fmt.Errorf("target: both GOOS and GOARCH are required when no named target is given")
	}
	switch goos + "/" + goarch {
	case "darwin/arm64":
		return &Spec{
			GOOS: "darwin", GOARCH: "arm64", Triple: "arm64-apple-macosx14.0.0",
			CPU: "apple-m1",
			PointerSize: 8, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIAAPCS64,
			DefaultGC: GCGoGC, DefaultSched: SchedCoroMN, DefaultCWrap: CWrapSafeDefault,
		}, nil
	case "darwin/amd64":
		return &Spec{
			GOOS: "darwin", GOARCH: "amd64", Triple: "x86_64-apple-macosx14.0.0",
			PointerSize: 8, GoWordSize: 8, MaxAlign: 8,
			CABI: CABISysV,
			DefaultGC: GCGoGC, DefaultSched: SchedCoroMN, DefaultCWrap: CWrapSafeDefault,
		}, nil
	case "linux/amd64":
		return &Spec{
			GOOS: "linux", GOARCH: "amd64", Triple: "x86_64-unknown-linux-gnu",
			PointerSize: 8, GoWordSize: 8, MaxAlign: 8,
			CABI: CABISysV,
			DefaultGC: GCGoGC, DefaultSched: SchedCoroMN, DefaultCWrap: CWrapSafeDefault,
		}, nil
	case "linux/arm64":
		return &Spec{
			GOOS: "linux", GOARCH: "arm64", Triple: "aarch64-unknown-linux-gnu",
			PointerSize: 8, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIAAPCS64,
			DefaultGC: GCGoGC, DefaultSched: SchedCoroMN, DefaultCWrap: CWrapSafeDefault,
		}, nil
	case "windows/amd64":
		return &Spec{
			GOOS: "windows", GOARCH: "amd64", Triple: "x86_64-pc-windows-msvc",
			PointerSize: 8, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIWin64,
			DefaultGC: GCGoGC, DefaultSched: SchedCoroMN, DefaultCWrap: CWrapSafeDefault,
		}, nil
	case "windows/arm64":
		return &Spec{
			GOOS: "windows", GOARCH: "arm64", Triple: "aarch64-pc-windows-msvc",
			PointerSize: 8, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIWin64,
			DefaultGC: GCGoGC, DefaultSched: SchedCoroMN, DefaultCWrap: CWrapSafeDefault,
		}, nil
	case "windows/386":
		return &Spec{
			GOOS: "windows", GOARCH: "386", Triple: "i386-pc-windows-msvc",
			PointerSize: 4, GoWordSize: 4, MaxAlign: 4,
			CABI: CABIWin32,
			DefaultGC: GCGoGC, DefaultSched: SchedCoroMN, DefaultCWrap: CWrapSafeDefault,
		}, nil
	case "js/wasm":
		return &Spec{
			GOOS: "js", GOARCH: "wasm", Triple: "wasm32-unknown-emscripten",
			PointerSize: 4, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIWasmILP32, WasmProfile: WasmJ32, WasmProvider: "emscripten",
			DefaultGC: GCLinear, DefaultSched: SchedCoroWasm, DefaultCWrap: CWrapUnwrapped,
			Linker: "emcc",
		}, nil
	case "wasip1/wasm":
		return &Spec{
			GOOS: "wasip1", GOARCH: "wasm", Triple: "wasm32-unknown-wasip1",
			PointerSize: 4, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIWasmILP32, WasmProfile: WasmW32, WasmProvider: "wasi",
			DefaultGC: GCLinear, DefaultSched: SchedCoroWasm, DefaultCWrap: CWrapUnwrapped,
			Linker: "wasm-ld",
		}, nil
	default:
		return nil, fmt.Errorf("target: unsupported GOOS/GOARCH %s/%s", goos, goarch)
	}
}

func resolveNamed(name string) (*Spec, error) {
	switch name {
	case "wasi":
		s, _ := Resolve("wasip1", "wasm", "")
		s.Name = "wasi"
		return s, nil
	case "gojs":
		return &Spec{
			Name: "gojs", GOOS: "js", GOARCH: "wasm", Triple: "wasm32-unknown-unknown",
			PointerSize: 4, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIWasmILP32, WasmProfile: WasmJ32, WasmProvider: "gojs",
			DefaultGC: GCLinear, DefaultSched: SchedCoroWasm, DefaultCWrap: CWrapUnwrapped,
			Linker:    "wasm-ld",
			BuildTags: []string{"llgo.wasm.gojs"},
		}, nil
	case "emscripten":
		s, _ := Resolve("js", "wasm", "")
		s.Name = "emscripten"
		s.BuildTags = []string{"llgo.wasm.emscripten"}
		return s, nil
	case "emscripten-memory64":
		return &Spec{
			Name: "emscripten-memory64", GOOS: "js", GOARCH: "wasm", Triple: "wasm64-unknown-emscripten",
			PointerSize: 8, GoWordSize: 8, MaxAlign: 8,
			CABI: CABIWasmLP64, WasmProfile: WasmJ64, WasmProvider: "emscripten",
			DefaultGC: GCLinear, DefaultSched: SchedCoroWasm, DefaultCWrap: CWrapUnwrapped,
			Linker:    "emcc",
			BuildTags: []string{"llgo.wasm.emscripten", "llgo.wasm.emscripten.memory64", "llgo.wasm.memory64"},
		}, nil
	case "esp32":
		return &Spec{
			Name: "esp32", GOOS: "linux", GOARCH: "arm", Triple: "xtensa-esp32-elf",
			PointerSize: 4, GoWordSize: 4, MaxAlign: 4,
			CABI: CABIEmbedded,
			DefaultGC: GCTiny, DefaultSched: SchedCoroBaremetal, DefaultCWrap: CWrapUnwrapped,
			Embedded: true, CPU: "esp32", BinaryFormat: "esp32", BuildTags: []string{"baremetal", "esp32", "xtensa"},
		}, nil
	case "esp32s3":
		return &Spec{
			Name: "esp32s3", GOOS: "linux", GOARCH: "arm", Triple: "xtensa-esp32s3-elf",
			PointerSize: 4, GoWordSize: 4, MaxAlign: 4,
			CABI: CABIEmbedded,
			DefaultGC: GCTiny, DefaultSched: SchedCoroBaremetal, DefaultCWrap: CWrapUnwrapped,
			Embedded: true, CPU: "esp32s3", BinaryFormat: "esp32s3", BuildTags: []string{"baremetal", "esp32s3", "xtensa"},
		}, nil
	case "esp32c3":
		return &Spec{
			Name: "esp32c3", GOOS: "linux", GOARCH: "arm", Triple: "riscv32-unknown-elf",
			PointerSize: 4, GoWordSize: 4, MaxAlign: 4,
			CABI: CABIEmbedded,
			DefaultGC: GCTiny, DefaultSched: SchedCoroBaremetal, DefaultCWrap: CWrapUnwrapped,
			Embedded: true, CPU: "generic-rv32", Features: "+c,+m", BinaryFormat: "esp32c3",
			BuildTags: []string{"baremetal", "esp32c3", "riscv32"},
		}, nil
	case "esp32c6":
		return &Spec{
			Name: "esp32c6", GOOS: "linux", GOARCH: "arm", Triple: "riscv32-unknown-elf",
			PointerSize: 4, GoWordSize: 4, MaxAlign: 4,
			CABI: CABIEmbedded,
			DefaultGC: GCTiny, DefaultSched: SchedCoroBaremetal, DefaultCWrap: CWrapUnwrapped,
			Embedded: true, CPU: "generic-rv32", Features: "+c,+m,+a", BinaryFormat: "esp32c6",
			BuildTags: []string{"baremetal", "esp32c6", "riscv32"},
		}, nil
	case "cortex-m4":
		return &Spec{
			Name: "cortex-m4", GOOS: "linux", GOARCH: "arm", Triple: "thumbv7em-none-eabi",
			PointerSize: 4, GoWordSize: 4, MaxAlign: 4,
			CABI: CABIEmbedded,
			DefaultGC: GCTiny, DefaultSched: SchedCoroBaremetal, DefaultCWrap: CWrapUnwrapped,
			Embedded: true, CPU: "cortex-m4",
			BuildTags: []string{"baremetal", "cortexm", "cortexm4"},
		}, nil
	default:
		return nil, fmt.Errorf("target: unknown named target %q", name)
	}
}
