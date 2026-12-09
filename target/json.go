package target

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// jsonFlexBool unmarshals both JSON booleans (`true`) and TinyGo-style string
// booleans (`"true"`, `"false"`).
type jsonFlexBool bool

func (b *jsonFlexBool) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	switch s {
	case "true", `"true"`:
		*b = true
		return nil
	case "false", `"false"`, `""`, "null":
		*b = false
		return nil
	default:
		return fmt.Errorf("invalid boolean value %s", s)
	}
}

// JSONTargetSpec mirrors the TinyGo / llgo target JSON schema (targets/*.json)
// with full multi-inheritance (`inherits`) support.
type JSONTargetSpec struct {
	Inherits           []string      `json:"inherits,omitempty"`
	LLVMTarget         string        `json:"llvm-target,omitempty"`
	CPU                string        `json:"cpu,omitempty"`
	Features           string        `json:"features,omitempty"`
	GOOS               string        `json:"goos,omitempty"`
	GOARCH             string        `json:"goarch,omitempty"`
	BuildTags          []string      `json:"build-tags,omitempty"`
	GC                 string        `json:"gc,omitempty"`
	Scheduler          string        `json:"scheduler,omitempty"`
	Linker             string        `json:"linker,omitempty"`
	LinkerScript       string        `json:"linkerscript,omitempty"`
	CFlags             []string      `json:"cflags,omitempty"`
	LDFlags            []string      `json:"ldflags,omitempty"`
	ExtraFiles         []string      `json:"extra-files,omitempty"`
	WasmProfile        string        `json:"wasm-profile,omitempty"`
	WasmProvider       string        `json:"wasm-provider,omitempty"`
	WasmInitialMemory  uint64        `json:"wasm-initial-memory,omitempty"`
	WasmMaxMemory      uint64        `json:"wasm-max-memory,omitempty"`
	WasmStackSize      uint64        `json:"wasm-stack-size,omitempty"`
	Emulator           string        `json:"emulator,omitempty"`
	BinaryFormat       string        `json:"binary-format,omitempty"`
	UF2FamilyID        string        `json:"uf2-family-id,omitempty"`
	DefaultStackSize   int64         `json:"default-stack-size,omitempty"`
	FlashMethod        string        `json:"flash-method,omitempty"`
	FlashCommand       string        `json:"flash-command,omitempty"`
	Flash1200BpsReset  *jsonFlexBool `json:"flash-1200-bps-reset,omitempty"`
	MSDVolumeName      []string      `json:"msd-volume-name,omitempty"`
	MSDFirmwareName    string        `json:"msd-firmware-name,omitempty"`
	RP2040BootPatch    *jsonFlexBool `json:"rp2040-boot-patch,omitempty"`
	RTLib              string        `json:"rtlib,omitempty"`
	LibC               string        `json:"libc,omitempty"`
	Serial             string        `json:"serial,omitempty"`
	SerialPorts        []string      `json:"serial-port,omitempty"`
	DebugServer        string        `json:"debug-server,omitempty"`
	GDB                []string      `json:"gdb,omitempty"`
	OpenOCDInterface   string        `json:"openocd-interface,omitempty"`
	OpenOCDTransport   string        `json:"openocd-transport,omitempty"`
	OpenOCDTarget      string        `json:"openocd-target,omitempty"`
	OpenOCDCommands    []string      `json:"openocd-commands,omitempty"`
	CodeModel          string        `json:"code-model,omitempty"`
	RelocationModel    string        `json:"relocation-model,omitempty"`
	TargetABI          string        `json:"target-abi,omitempty"`
}

// ResolveWithDirs resolves a target Spec from GOOS/GOARCH, a built-in profile
// name, a direct path to a TinyGo/llgo target JSON file, or a target name found
// inside searchDirs or LLGO2_TARGETS_DIR.
func ResolveWithDirs(goos, goarch, named string, searchDirs ...string) (*Spec, error) {
	if named != "" {
		dirs := collectTargetSearchDirs(searchDirs)
		// 1. Direct JSON file path (explicit .json or existing file).
		if strings.HasSuffix(named, ".json") {
			return LoadJSONFile(named, dirs...)
		}
		if st, err := os.Stat(named); err == nil && !st.IsDir() {
			return LoadJSONFile(named, dirs...)
		}
		// 2. Look up <named>.json in explicit searchDirs / LLGO2_TARGETS_DIR.
		if p := findTargetJSON(named, dirs); p != "" {
			return LoadJSONFile(p, dirs...)
		}
		// 3. Built-in named profiles.
		return resolveNamed(named)
	}
	return resolveGOOSArch(goos, goarch)
}

func collectTargetSearchDirs(extra []string) []string {
	var dirs []string
	seen := make(map[string]bool)
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		if abs, err := filepath.Abs(d); err == nil {
			d = abs
		}
		if !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	for _, d := range extra {
		add(d)
	}
	if env := os.Getenv("LLGO2_TARGETS_DIR"); env != "" {
		for _, part := range filepath.SplitList(env) {
			add(part)
		}
	}
	if env := os.Getenv("LLGO_TARGETS_DIR"); env != "" {
		for _, part := range filepath.SplitList(env) {
			add(part)
		}
	}
	if root := os.Getenv("LLGO2_ROOT"); root != "" {
		cand := filepath.Join(root, "targets")
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			add(cand)
		}
	}
	if root := os.Getenv("LLGO_ROOT"); root != "" {
		cand := filepath.Join(root, "targets")
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			add(cand)
		}
	}
	return dirs
}

func findTargetJSON(name string, dirs []string) string {
	file := name
	if !strings.HasSuffix(file, ".json") {
		file += ".json"
	}
	for _, d := range dirs {
		cand := filepath.Join(d, file)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// LoadJSONFile loads a TinyGo / llgo compatible target JSON specification,
// recursively resolving all `inherits` parent specs and relative asset paths.
func LoadJSONFile(jsonPath string, searchDirs ...string) (*Spec, error) {
	absPath, err := filepath.Abs(jsonPath)
	if err != nil {
		return nil, fmt.Errorf("target: resolve path %q: %w", jsonPath, err)
	}
	baseDir := filepath.Dir(absPath)
	dirs := collectTargetSearchDirs(append([]string{baseDir}, searchDirs...))

	merged := &JSONTargetSpec{}
	visiting := make(map[string]bool)
	if err := loadAndMergeJSON(absPath, dirs, visiting, merged); err != nil {
		return nil, err
	}

	name := strings.TrimSuffix(filepath.Base(absPath), ".json")
	return jsonToSpec(name, baseDir, merged)
}

func loadAndMergeJSON(path string, dirs []string, visiting map[string]bool, out *JSONTargetSpec) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if visiting[abs] {
		return fmt.Errorf("target: circular inherits involving %q", abs)
	}
	visiting[abs] = true
	defer delete(visiting, abs)

	data, err := os.ReadFile(abs)
	if err != nil {
		return fmt.Errorf("target: read %q: %w", abs, err)
	}
	var cur JSONTargetSpec
	if err := json.Unmarshal(data, &cur); err != nil {
		return fmt.Errorf("target: parse %q: %w", abs, err)
	}

	curDir := filepath.Dir(abs)
	localDirs := append([]string{curDir}, dirs...)
	for _, parent := range cur.Inherits {
		parentPath := ""
		if strings.HasSuffix(parent, ".json") {
			if st, serr := os.Stat(parent); serr == nil && !st.IsDir() {
				parentPath = parent
			}
		}
		if parentPath == "" {
			parentPath = findTargetJSON(parent, localDirs)
		}
		if parentPath == "" {
			return fmt.Errorf("target: %q inherits unknown target %q (searched %v)", abs, parent, localDirs)
		}
		if err := loadAndMergeJSON(parentPath, dirs, visiting, out); err != nil {
			return err
		}
	}

	mergeJSONSpec(out, &cur, curDir)
	return nil
}

func resolveTargetAssetPath(rel, specDir string) string {
	if rel == "" || filepath.IsAbs(rel) {
		return rel
	}
	// TinyGo/llgo JSON specs commonly write "targets/esp32c3.memory.ld" relative
	// to the repo root that contains `targets/`. Check both specDir and its parent.
	cand1 := filepath.Join(specDir, filepath.FromSlash(rel))
	if _, err := os.Stat(cand1); err == nil {
		return cand1
	}
	parent := filepath.Dir(specDir)
	cand2 := filepath.Join(parent, filepath.FromSlash(rel))
	if _, err := os.Stat(cand2); err == nil {
		return cand2
	}
	if strings.HasPrefix(rel, "targets/") {
		cand3 := filepath.Join(specDir, filepath.FromSlash(strings.TrimPrefix(rel, "targets/")))
		if _, err := os.Stat(cand3); err == nil {
			return cand3
		}
	}
	return cand1
}

func mergeJSONSpec(dst, src *JSONTargetSpec, srcDir string) {
	if src.LLVMTarget != "" {
		dst.LLVMTarget = src.LLVMTarget
	}
	if src.CPU != "" {
		dst.CPU = src.CPU
	}
	if src.Features != "" {
		if dst.Features == "" {
			dst.Features = src.Features
		} else {
			dst.Features = dst.Features + "," + src.Features
		}
	}
	if src.GOOS != "" {
		dst.GOOS = src.GOOS
	}
	if src.GOARCH != "" {
		dst.GOARCH = src.GOARCH
	}
	if len(src.BuildTags) > 0 {
		seen := make(map[string]bool, len(dst.BuildTags))
		for _, t := range dst.BuildTags {
			seen[t] = true
		}
		for _, t := range src.BuildTags {
			if t != "" && !seen[t] {
				seen[t] = true
				dst.BuildTags = append(dst.BuildTags, t)
			}
		}
	}
	if src.GC != "" {
		dst.GC = src.GC
	}
	if src.Scheduler != "" {
		dst.Scheduler = src.Scheduler
	}
	if src.Linker != "" {
		dst.Linker = src.Linker
	}
	if src.LinkerScript != "" {
		dst.LinkerScript = resolveTargetAssetPath(src.LinkerScript, srcDir)
	}
	if len(src.CFlags) > 0 {
		dst.CFlags = append(dst.CFlags, src.CFlags...)
	}
	if len(src.LDFlags) > 0 {
		dst.LDFlags = append(dst.LDFlags, src.LDFlags...)
	}
	if len(src.ExtraFiles) > 0 {
		for _, ef := range src.ExtraFiles {
			if ef != "" {
				dst.ExtraFiles = append(dst.ExtraFiles, resolveTargetAssetPath(ef, srcDir))
			}
		}
	}
	if src.WasmProfile != "" {
		dst.WasmProfile = src.WasmProfile
	}
	if src.WasmProvider != "" {
		dst.WasmProvider = src.WasmProvider
	}
	if src.WasmInitialMemory > 0 {
		dst.WasmInitialMemory = src.WasmInitialMemory
	}
	if src.WasmMaxMemory > 0 {
		dst.WasmMaxMemory = src.WasmMaxMemory
	}
	if src.WasmStackSize > 0 {
		dst.WasmStackSize = src.WasmStackSize
	}
	if src.Emulator != "" {
		dst.Emulator = src.Emulator
	}
	if src.BinaryFormat != "" {
		dst.BinaryFormat = src.BinaryFormat
	}
	if src.UF2FamilyID != "" {
		dst.UF2FamilyID = src.UF2FamilyID
	}
	if src.DefaultStackSize > 0 {
		dst.DefaultStackSize = src.DefaultStackSize
	}
	if src.FlashMethod != "" {
		dst.FlashMethod = src.FlashMethod
	}
	if src.FlashCommand != "" {
		dst.FlashCommand = src.FlashCommand
	}
	if src.Flash1200BpsReset != nil {
		v := *src.Flash1200BpsReset
		dst.Flash1200BpsReset = &v
	}
	if len(src.MSDVolumeName) > 0 {
		dst.MSDVolumeName = append([]string(nil), src.MSDVolumeName...)
	}
	if src.MSDFirmwareName != "" {
		dst.MSDFirmwareName = src.MSDFirmwareName
	}
	if src.RP2040BootPatch != nil {
		v := *src.RP2040BootPatch
		dst.RP2040BootPatch = &v
	}
	if src.RTLib != "" {
		dst.RTLib = src.RTLib
	}
	if src.LibC != "" {
		dst.LibC = src.LibC
	}
	if src.Serial != "" {
		dst.Serial = src.Serial
	}
	if len(src.SerialPorts) > 0 {
		dst.SerialPorts = append([]string(nil), src.SerialPorts...)
	}
	if src.DebugServer != "" {
		dst.DebugServer = src.DebugServer
	}
	if len(src.GDB) > 0 {
		dst.GDB = append([]string(nil), src.GDB...)
	}
	if src.OpenOCDInterface != "" {
		dst.OpenOCDInterface = src.OpenOCDInterface
	}
	if src.OpenOCDTransport != "" {
		dst.OpenOCDTransport = src.OpenOCDTransport
	}
	if src.OpenOCDTarget != "" {
		dst.OpenOCDTarget = src.OpenOCDTarget
	}
	if len(src.OpenOCDCommands) > 0 {
		dst.OpenOCDCommands = append(dst.OpenOCDCommands, src.OpenOCDCommands...)
	}
	if src.CodeModel != "" {
		dst.CodeModel = src.CodeModel
	}
	if src.RelocationModel != "" {
		dst.RelocationModel = src.RelocationModel
	}
	if src.TargetABI != "" {
		dst.TargetABI = src.TargetABI
	}
}

func jsonToSpec(name, specDir string, j *JSONTargetSpec) (*Spec, error) {
	if j.LLVMTarget == "" {
		return nil, fmt.Errorf("target: JSON spec %q is missing required field \"llvm-target\"", name)
	}
	triple := j.LLVMTarget
	lowTriple := strings.ToLower(triple)

	s := &Spec{
		Name:              name,
		GOOS:              j.GOOS,
		GOARCH:            j.GOARCH,
		Triple:            triple,
		CPU:               j.CPU,
		Features:          j.Features,
		BuildTags:         append([]string(nil), j.BuildTags...),
		WasmProvider:      strings.ToLower(j.WasmProvider),
		WasmInitialMemory: j.WasmInitialMemory,
		WasmMaxMemory:     j.WasmMaxMemory,
		WasmStackSize:     j.WasmStackSize,
		Linker:            j.Linker,
		LinkerScript:      j.LinkerScript,
		CFlags:            append([]string(nil), j.CFlags...),
		LDFlags:           append([]string(nil), j.LDFlags...),
		ExtraFiles:        append([]string(nil), j.ExtraFiles...),
		Emulator:          j.Emulator,
		BinaryFormat:      j.BinaryFormat,
		UF2FamilyID:       j.UF2FamilyID,
		StackSize:         j.DefaultStackSize,
		FlashMethod:       j.FlashMethod,
		FlashCommand:      j.FlashCommand,
		Flash1200BpsReset: j.Flash1200BpsReset != nil && bool(*j.Flash1200BpsReset),
		MSDVolumeName:     append([]string(nil), j.MSDVolumeName...),
		MSDFirmwareName:   j.MSDFirmwareName,
		RP2040BootPatch:   j.RP2040BootPatch != nil && bool(*j.RP2040BootPatch),
		Serial:            j.Serial,
		SerialPorts:       append([]string(nil), j.SerialPorts...),
		DebugServer:       j.DebugServer,
		GDB:               append([]string(nil), j.GDB...),
		OpenOCDInterface:  j.OpenOCDInterface,
		OpenOCDTransport:  j.OpenOCDTransport,
		OpenOCDTarget:     j.OpenOCDTarget,
		OpenOCDCommands:   append([]string(nil), j.OpenOCDCommands...),
		RTLib:             j.RTLib,
		LibC:              j.LibC,
		CodeModel:         j.CodeModel,
		RelocationModel:   j.RelocationModel,
		TargetABI:         j.TargetABI,
		SpecDir:           specDir,
	}
	if s.WasmInitialMemory != 0 && s.WasmInitialMemory%65536 != 0 {
		return nil, fmt.Errorf("target %q: wasm-initial-memory (%d) must be a multiple of 65536", name, s.WasmInitialMemory)
	}
	if s.WasmMaxMemory != 0 && s.WasmMaxMemory%65536 != 0 {
		return nil, fmt.Errorf("target %q: wasm-max-memory (%d) must be a multiple of 65536", name, s.WasmMaxMemory)
	}
	if s.WasmStackSize != 0 && s.WasmStackSize%16 != 0 {
		return nil, fmt.Errorf("target %q: wasm-stack-size (%d) must be a multiple of 16", name, s.WasmStackSize)
	}

	// Classify Wasm vs Embedded vs Native from wasm-profile / triple / tags.
	isWasm := strings.HasPrefix(lowTriple, "wasm") || j.GOARCH == "wasm" || j.WasmProfile != ""
	if isWasm {
		s.GOARCH = "wasm"
		s.DefaultGC = GCLinear
		s.DefaultSched = SchedCoroWasm
		s.DefaultCWrap = CWrapUnwrapped
		switch strings.ToLower(j.WasmProfile) {
		case "j64":
			s.WasmProfile = WasmJ64
		case "j32":
			s.WasmProfile = WasmJ32
		case "w32":
			s.WasmProfile = WasmW32
		default:
			if strings.HasPrefix(lowTriple, "wasm64") {
				s.WasmProfile = WasmJ64
			} else if strings.Contains(lowTriple, "emscripten") || s.GOOS == "js" || s.WasmProvider == "emscripten" || s.WasmProvider == "gojs" {
				s.WasmProfile = WasmJ32
			} else {
				s.WasmProfile = WasmW32
			}
		}
		if s.WasmProfile == WasmJ64 {
			s.PointerSize = 8
			s.GoWordSize = 8
			s.MaxAlign = 8
			s.CABI = CABIWasmLP64
			if s.GOOS == "" {
				s.GOOS = "js"
			}
			if s.WasmProvider == "" {
				s.WasmProvider = "emscripten"
			}
		} else {
			s.PointerSize = 4
			s.GoWordSize = 8
			s.MaxAlign = 8
			s.CABI = CABIWasmILP32
			if s.WasmProfile == WasmJ32 {
				if s.GOOS == "" {
					s.GOOS = "js"
				}
				if s.WasmProvider == "" {
					s.WasmProvider = "emscripten"
				}
			} else {
				if s.GOOS == "" {
					s.GOOS = "wasip1"
				}
				if s.WasmProvider == "" {
					s.WasmProvider = "wasi"
				}
			}
		}
		if s.Linker == "" {
			if s.WasmProvider == "emscripten" {
				s.Linker = "emcc"
			} else {
				s.Linker = "wasm-ld"
			}
		}
	} else {
		isEmb := hasTag(s.BuildTags, "baremetal") ||
			strings.HasPrefix(lowTriple, "thumb") ||
			strings.HasPrefix(lowTriple, "riscv32") ||
			strings.HasPrefix(lowTriple, "xtensa") ||
			strings.HasPrefix(lowTriple, "avr") ||
			strings.Contains(lowTriple, "-none-") ||
			strings.HasSuffix(lowTriple, "-elf")
		if isEmb {
			s.Embedded = true
			s.CABI = CABIEmbedded
			s.DefaultGC = GCTiny
			s.DefaultSched = SchedCoroBaremetal
			s.DefaultCWrap = CWrapUnwrapped
			if strings.HasPrefix(lowTriple, "avr") {
				s.PointerSize = 2
				s.GoWordSize = 4
				s.MaxAlign = 2
			} else {
				s.PointerSize = 4
				s.GoWordSize = 4
				s.MaxAlign = 4
			}
			if s.GOOS == "" {
				s.GOOS = "linux"
			}
			if s.GOARCH == "" {
				s.GOARCH = "arm"
			}
		} else {
			// Native target JSON fallback.
			s.PointerSize = 8
			s.GoWordSize = 8
			s.MaxAlign = 8
			s.CABI = CABISysV
			s.DefaultGC = GCGoGC
			s.DefaultSched = SchedCoroMN
			s.DefaultCWrap = CWrapSafeDefault
			if strings.Contains(lowTriple, "aarch64") || strings.Contains(lowTriple, "arm64") {
				s.CABI = CABIAAPCS64
			}
		}
	}

	// Honor explicit GC override in JSON ("none", "leaking", "nogc", "tiny", "linear", "gogc", "bdwgc").
	switch strings.ToLower(j.GC) {
	case "none", "leaking", "nogc":
		s.DefaultGC = GCNoGC
	case "tiny":
		s.DefaultGC = GCTiny
	case "linear":
		s.DefaultGC = GCLinear
	case "gogc":
		s.DefaultGC = GCGoGC
	case "bdwgc":
		s.DefaultGC = GCBDWGC
	}

	// Normalize TinyGo's "thumbv7em-unknown-unknown-eabi" -> "thumbv7em-none-eabi"
	// only if needed? LLVM 22 accepts both, so keep exact triple from JSON.
	return s, nil
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}
