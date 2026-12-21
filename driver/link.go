package driver

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/driver/cfence"
	"github.com/xgo-dev/llgo2/driver/native"
	"github.com/xgo-dev/llgo2/driver/wasmpack"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/llvmtool"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func collectNativeFiles(dir string) map[string][]byte {
	if dir == "" || strings.HasPrefix(dir, "<") {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out map[string][]byte
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		ext := filepath.Ext(name)
		if !native.IsNativeSourceExt(ext) && !native.IsNativeHeaderExt(ext) {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			if out == nil {
				out = make(map[string][]byte)
			}
			out[name] = data
		}
	}
	return out
}

func linkObjectsForTarget(spec *target.Spec, cacheDir string, objs []string, runtimeC string, extraLibs []string, outputPath string, hasCCallback bool) error {
	if spec != nil && spec.IsWasm() {
		return linkWasmTarget(spec, objs, runtimeC, extraLibs, outputPath)
	}
	if spec != nil && spec.Embedded {
		return linkEmbeddedTarget(spec, objs, runtimeC, extraLibs, outputPath)
	}
	if hasCCallback {
		if metaObj, cleanupMeta, merr := cfence.BuildStaticMetadataObj(spec, cacheDir, objs, runtimeC, extraLibs); merr == nil && metaObj != "" {
			defer cleanupMeta()
			objs = append(append([]string(nil), objs...), metaObj)
		}
	}
	if spec != nil && spec.GOOS == "darwin" && (spec.GOARCH == "arm64" || spec.GOARCH == "amd64") {
		needsClangDriver := false
		for _, fl := range extraLibs {
			if strings.HasPrefix(fl, "-fprofile-") || strings.HasPrefix(fl, "-fsanitize=") {
				needsClangDriver = true
				break
			}
		}
		if !needsClangDriver && (runtimeC == "" || strings.HasSuffix(runtimeC, ".o") || strings.HasSuffix(runtimeC, ".a")) {
			if tried, err := tryDirectDarwinLink(spec.GOARCH, cacheDir, objs, runtimeC, extraLibs, outputPath); tried {
				return err
			}
		}
	}
	if spec != nil && spec.GOOS == "linux" {
		if lldPath, err := findLLDTool("ld.lld"); err == nil {
			hasFuseLD := false
			hasSanitizer := false
			for _, f := range extraLibs {
				if strings.HasPrefix(f, "-fuse-ld=") {
					hasFuseLD = true
				}
				if strings.HasPrefix(f, "-fsanitize=") {
					hasSanitizer = true
				}
			}
			if !hasFuseLD {
				if hasSanitizer {
					extraLibs = append([]string{"-fuse-ld=" + lldPath}, extraLibs...)
				} else {
					extraLibs = append([]string{"-fuse-ld=" + lldPath, "-Wl,-z,pack-relative-relocs", "-Wl,--icf=safe"}, extraLibs...)
				}
			}
		}
		needsLibCXX := false
		hasLibCXXABI := false
		for _, f := range extraLibs {
			if f == "-lc++" || f == "-lc++abi" {
				needsLibCXX = true
			}
			if f == "-lc++abi" {
				hasLibCXXABI = true
			}
		}
		if needsLibCXX {
			if st, err := os.Stat("/usr/lib/llvm-22/lib"); err == nil && st.IsDir() {
				extraLibs = append([]string{"-L/usr/lib/llvm-22/lib", "-Wl,-rpath,/usr/lib/llvm-22/lib"}, extraLibs...)
			}
			if !hasLibCXXABI && hasLinuxLibCXXABI() {
				extraLibs = append(extraLibs, "-lc++abi")
			}
		}
	} else if spec != nil && spec.GOOS == "windows" {
		needsLibCXX := false
		hasUnwind := false
		for _, f := range extraLibs {
			if f == "-lc++" {
				needsLibCXX = true
			} else if f == "-lunwind" {
				hasUnwind = true
			}
		}
		winLibs := append([]string(nil), extraLibs...)
		if needsLibCXX && !hasUnwind {
			winLibs = append(winLibs, "-lunwind")
		}
		extraLibs = append(winLibs,
			"-Wl,--stack,33554432",
			"-Wl,--icf=safe",
			"-lws2_32", "-lsynchronization", "-ladvapi32", "-lkernel32", "-luserenv", "-lntdll",
		)
	}
	return linkObjects(spec, objs, runtimeC, extraLibs, outputPath)
}

func hasLinuxLibCXXABI() bool {
	for _, p := range []string{
		"/usr/lib/llvm-22/lib/libc++abi.so",
		"/usr/lib/llvm-22/lib/libc++abi.a",
		"/usr/lib/x86_64-linux-gnu/libc++abi.so",
		"/usr/lib/aarch64-linux-gnu/libc++abi.so",
		"/usr/lib/libc++abi.so",
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func findLLDTool(name string) (string, error) {
	p, err := llvmtool.FindTool(name)
	if err != nil {
		return "", fmt.Errorf("driver: %w", err)
	}
	return p, nil
}

func linkWasmTarget(spec *target.Spec, objs []string, runtimeObj string, extraLibs []string, outputPath string) error {
	isGoJS := spec.WasmProvider == "gojs"
	isEmscripten := !isGoJS && (spec.WasmProvider == "emscripten" || spec.Linker == "emcc" ||
		spec.WasmProfile == target.WasmJ32 || spec.WasmProfile == target.WasmJ64 ||
		strings.Contains(spec.Triple, "emscripten"))
	if isEmscripten {
		return linkEmscriptenTarget(spec, objs, runtimeObj, extraLibs, outputPath)
	}
	wasmLD, err := findLLDTool("wasm-ld")
	if err != nil {
		return err
	}
	hasEntryFlag := false
	preserveDebug := false
	for _, f := range extraLibs {
		if f == "--no-entry" || strings.HasPrefix(f, "--entry") || f == "-e" {
			hasEntryFlag = true
		}
		if f == "--llgo2-preserve-debug" {
			preserveDebug = true
		}
	}
	args := []string{"--gc-sections"}
	if !preserveDebug {
		args = append(args, "--strip-debug")
	}
	if !hasEntryFlag {
		args = append(args, "--entry=_start", "--export=_start")
	}
	if isGoJS {
		args = append(args, "--export-memory")
	}
	if spec.WasmInitialMemory > 0 {
		args = append(args, fmt.Sprintf("--initial-memory=%d", spec.WasmInitialMemory))
	}
	if spec.WasmMaxMemory > 0 {
		args = append(args, fmt.Sprintf("--max-memory=%d", spec.WasmMaxMemory))
	}
	if spec.WasmStackSize > 0 {
		args = append(args, "-z", fmt.Sprintf("stack-size=%d", spec.WasmStackSize))
	}
	args = append(args, objs...)
	if runtimeObj != "" {
		args = append(args, runtimeObj)
	}
	if wasiLibC := findWasiLibC(); wasiLibC != "" {
		args = append(args, wasiLibC)
	}
	for _, f := range spec.LDFlags {
		if f != "" {
			args = append(args, expandTargetRootToken(f, spec))
		}
	}
	for _, f := range extraLibs {
		if f == "" || f == "--llgo2-preserve-debug" || f == "-lm" || f == "-lpthread" || f == "-ldl" || f == "-lresolv" {
			continue
		}
		if strings.HasPrefix(f, "-Wl,") {
			args = append(args, strings.Split(strings.TrimPrefix(f, "-Wl,"), ",")...)
			continue
		}
		args = append(args, f)
	}
	args = append(args, "-o", outputPath)
	cmd := exec.Command(wasmLD, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("driver: wasm-ld link failed (%s): %v\n%s", spec.Triple, err, string(out))
	}
	return nil
}

func linkEmscriptenTarget(spec *target.Spec, objs []string, runtimeObj string, extraLibs []string, outputPath string) error {
	emccBin, err := exec.LookPath("emcc")
	if err != nil {
		if _, stErr := os.Stat("/opt/homebrew/bin/emcc"); stErr == nil {
			emccBin = "/opt/homebrew/bin/emcc"
		} else {
			return fmt.Errorf("driver: emcc not found in PATH for target %q (install Emscripten)", spec.Triple)
		}
	}
	args := []string{"-O2", "-sALLOW_MEMORY_GROWTH=1", "-sEXIT_RUNTIME=1", "-Wl,--gc-sections"}
	if spec.WasmProfile == target.WasmJ64 || strings.HasPrefix(spec.Triple, "wasm64") {
		args = append([]string{"-m64"}, args...)
	}
	args = append(args, objs...)
	if runtimeObj != "" {
		args = append(args, runtimeObj)
	}
	for _, f := range extraLibs {
		if f == "" || f == "--llgo2-preserve-debug" || f == "-lm" || f == "-lpthread" || f == "-ldl" || f == "-lresolv" {
			continue
		}
		args = append(args, f)
	}
	args = append(args, "-o", outputPath)
	cmd := exec.Command(emccBin, args...)
	env := os.Environ()
	if os.Getenv("EM_NODE_JS") == "" {
		if nodeBin, nerr := exec.LookPath("node"); nerr == nil {
			env = append(env, "EM_NODE_JS="+nodeBin)
		}
	}
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("driver: emcc link failed (%s): %v\n%s", spec.Triple, err, string(out))
	}
	return nil
}

const cortexM4LinkerScript = `ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 512K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 256K
}
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
    .isr_vector : {
        . = ALIGN(4);
        KEEP(*(.isr_vector))
        . = ALIGN(4);
    } > FLASH
    .text : {
        . = ALIGN(4);
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > FLASH
    .init_array : {
        . = ALIGN(4);
        __init_array_start = .;
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        __init_array_end = .;
        . = ALIGN(4);
    } > FLASH
    _sidata = LOADADDR(.data);
    .data : {
        . = ALIGN(4);
        _sdata = .;
        *(.data .data.* .got .got.*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT> FLASH
    .bss (NOLOAD) : {
        . = ALIGN(4);
        _sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM
    .heap (NOLOAD) : {
        . = ALIGN(16);
        _heap_start = .;
    } > RAM
    _heap_end = _estack - 8K;
    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.comment)
        *(.eh_frame*)
    }
}
`

const riscv32LinkerScript = `ENTRY(_start)
MEMORY {
    RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 512K
}
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
    .text : {
        KEEP(*(.text.start))
        KEEP(*(.text._start))
        *(.text .text.*)
        *(.rodata .rodata.* .srodata .srodata.*)
        . = ALIGN(4);
    } > RAM
    .init_array : {
        . = ALIGN(4);
        __init_array_start = .;
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        __init_array_end = .;
        . = ALIGN(4);
    } > RAM
    .data : {
        . = ALIGN(4);
        *(.data .data.* .sdata .sdata.* .got .got.* .srodata .srodata.*)
        . = ALIGN(4);
    } > RAM
    .bss (NOLOAD) : {
        . = ALIGN(4);
        _sbss = .;
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM
    .heap (NOLOAD) : {
        . = ALIGN(16);
        _heap_start = .;
    } > RAM
    _heap_end = _estack - 8K;
    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
    }
}
`

func findExternalXtensaClang() string {
	if p := os.Getenv("LLGO2_ESP_CLANG"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	for _, name := range []string{"xtensa-esp32-elf-clang", "esp-clang"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		matches, _ := filepath.Glob(filepath.Join(home, ".espressif", "tools", "esp-clang", "*", "esp-clang", "bin", "clang"))
		if len(matches) > 0 {
			sort.Strings(matches)
			return matches[len(matches)-1]
		}
	}
	return ""
}

func findWasiLibC() string {
	for _, envName := range []string{"LLGO2_WASI_LIBC_DIR", "LLGO_WASI_LIBC_DIR", "WASI_SYSROOT"} {
		dir := strings.TrimSpace(os.Getenv(envName))
		if dir == "" {
			continue
		}
		for _, rel := range []string{
			"lib/wasm32-wasip1/libc.a",
			"lib/wasm32-wasi/libc.a",
			"libc.a",
		} {
			cand := filepath.Join(dir, rel)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	return ""
}

func expandTargetRootToken(s string, spec *target.Spec) string {
	if spec != nil && spec.SpecDir != "" && strings.Contains(s, "{root}") {
		return strings.ReplaceAll(s, "{root}", filepath.Dir(spec.SpecDir))
	}
	return s
}

func compileTargetExtraFiles(spec *target.Spec) ([]string, func()) {
	if spec == nil || len(spec.ExtraFiles) == 0 {
		return nil, func() {}
	}
	ccBin := ""
	if spec.IsXtensa() {
		ccBin = findExternalXtensaClang()
	} else {
		ccBin = findClangTool()
	}
	if ccBin == "" {
		return nil, func() {}
	}
	tmpDir, err := os.MkdirTemp("", "llgo2-extra-*")
	if err != nil {
		return nil, func() {}
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	var extraObjs []string
	for i, src := range spec.ExtraFiles {
		if src == "" {
			continue
		}
		if st, serr := os.Stat(src); serr != nil || st.IsDir() {
			continue
		}
		objOut := filepath.Join(tmpDir, fmt.Sprintf("extra_%d.o", i))
		cargs := []string{"--target=" + spec.Triple, "-ffreestanding", "-Os", "-ffunction-sections", "-fdata-sections"}
		if spec.CPU != "" {
			cargs = append(cargs, "-mcpu="+spec.CPU)
		}
		if spec.TargetABI != "" {
			cargs = append(cargs, "-mabi="+spec.TargetABI)
		}
		for _, cf := range spec.CFlags {
			if cf != "" {
				cargs = append(cargs, expandTargetRootToken(cf, spec))
			}
		}
		cargs = append(cargs, "-c", src, "-o", objOut)
		if err := exec.Command(ccBin, cargs...).Run(); err == nil {
			extraObjs = append(extraObjs, objOut)
		}
	}
	return extraObjs, cleanup
}

func findClangTool() string {
	return llvmtool.FindClang()
}

func linkEmbeddedTarget(spec *target.Spec, objs []string, runtimeObj string, extraLibs []string, outputPath string) error {
	extraObjs, cleanupExtra := compileTargetExtraFiles(spec)
	defer cleanupExtra()
	if spec != nil && spec.IsXtensa() {
		ccBin := findExternalXtensaClang()
		if ccBin == "" {
			return fmt.Errorf("driver: Xtensa link for %q requires Espressif LLVM 22 (esp-clang); install esp-clang or set LLGO2_ESP_CLANG", spec.Triple)
		}
		args := []string{"--target=" + spec.Triple}
		if spec.CPU != "" {
			args = append(args, "-mcpu="+spec.CPU)
		}
		args = append(args, "-nostdlib", "-Wl,--gc-sections")
		if spec.SpecDir != "" {
			args = append(args, "-L"+spec.SpecDir, "-L"+filepath.Dir(spec.SpecDir))
		}
		if spec.LinkerScript != "" {
			if _, serr := os.Stat(spec.LinkerScript); serr == nil {
				args = append(args, "-T", spec.LinkerScript)
			}
		}
		args = append(args, objs...)
		args = append(args, extraObjs...)
		if runtimeObj != "" {
			args = append(args, runtimeObj)
		}
		args = append(args, extraLibs...)
		args = append(args, "-o", outputPath)
		cmd := exec.Command(ccBin, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("driver: esp-clang Xtensa link failed (%s): %v\n%s", spec.Triple, err, string(out))
		}
		return nil
	}
	lld, err := findLLDTool("ld.lld")
	if err != nil {
		return err
	}
	var args []string
	switch {
	case strings.HasPrefix(spec.Triple, "thumb") || strings.HasPrefix(spec.Triple, "arm"):
		args = append(args, "-m", "armelf")
	case strings.HasPrefix(spec.Triple, "riscv32"):
		args = append(args, "-m", "elf32lriscv")
	case strings.HasPrefix(spec.Triple, "riscv64"):
		args = append(args, "-m", "elf64lriscv")
	case strings.HasPrefix(spec.Triple, "aarch64"):
		args = append(args, "-m", "aarch64elf")
	case strings.HasPrefix(spec.Triple, "x86_64"):
		args = append(args, "-m", "elf_x86_64")
	}
	args = append(args, "--gc-sections")
	if spec.SpecDir != "" {
		args = append(args, "-L", spec.SpecDir, "-L", filepath.Dir(spec.SpecDir))
	}
	hasScript := false
	for _, f := range extraLibs {
		if f == "-T" || strings.HasPrefix(f, "-T") {
			hasScript = true
			break
		}
	}
	var tmpScriptDir string
	if !hasScript && spec.LinkerScript != "" {
		if _, serr := os.Stat(spec.LinkerScript); serr == nil {
			args = append(args, "-T", spec.LinkerScript)
			if spec.StackSize > 0 {
				args = append(args, fmt.Sprintf("--defsym=_stack_size=%d", spec.StackSize))
			} else if strings.HasPrefix(spec.Triple, "thumb") || strings.HasPrefix(spec.Triple, "arm") {
				args = append(args, "--defsym=_stack_size=2048")
			}
			if strings.HasPrefix(spec.Triple, "riscv32") {
				args = append(args, "--no-relax")
			}
			hasScript = true
		}
	}
	if !hasScript {
		var ldScript string
		switch {
		case strings.HasPrefix(spec.Triple, "thumb") || strings.HasPrefix(spec.Triple, "arm"):
			ldScript = cortexM4LinkerScript
		case strings.HasPrefix(spec.Triple, "riscv32"):
			ldScript = riscv32LinkerScript
			args = append(args, "--no-relax")
		default:
			return fmt.Errorf("driver: no default embedded linker script for target %s (pass -T <script.ld>)", spec.Triple)
		}
		tmpScriptDir, err = os.MkdirTemp("", "llgo2-embld-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmpScriptDir)
		scriptPath := filepath.Join(tmpScriptDir, "target.ld")
		if err := os.WriteFile(scriptPath, []byte(ldScript), 0o644); err != nil {
			return err
		}
		args = append(args, "-T", scriptPath)
	}
	args = append(args, objs...)
	args = append(args, extraObjs...)
	if runtimeObj != "" {
		args = append(args, runtimeObj)
	}
	for _, f := range spec.LDFlags {
		if f == "" || f == "--undefined=_printf_float" {
			continue
		}
		args = append(args, expandTargetRootToken(f, spec))
	}
	for _, f := range extraLibs {
		if f == "" || f == "--llgo2-preserve-debug" || f == "-lm" || f == "-lpthread" || f == "-ldl" || f == "-lresolv" {
			continue
		}
		if strings.HasPrefix(f, "-Wl,") {
			args = append(args, strings.Split(strings.TrimPrefix(f, "-Wl,"), ",")...)
			continue
		}
		args = append(args, f)
	}
	args = append(args, "-o", outputPath)
	cmd := exec.Command(lld, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("driver: ld.lld embedded link failed (%s): %v\n%s", spec.Triple, err, string(out))
	}
	return nil
}

func resolveDarwinSDK(cacheDir string) string {
	// Zero-subprocess fast path: check standard CLT SDK location via os.Stat.
	const cltSDK = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
	if st, err := os.Stat(cltSDK); err == nil && st.IsDir() {
		return cltSDK
	}
	if cacheDir != "" {
		p := filepath.Join(cacheDir, "darwin_sdk.txt")
		if data, err := os.ReadFile(p); err == nil {
			sdk := strings.TrimSpace(string(data))
			if sdk != "" {
				if st, err := os.Stat(sdk); err == nil && st.IsDir() {
					return sdk
				}
			}
		}
	}
	out, err := exec.Command("xcrun", "--show-sdk-path").Output()
	if err != nil {
		return ""
	}
	sdk := strings.TrimSpace(string(out))
	if sdk != "" && cacheDir != "" {
		_ = os.WriteFile(filepath.Join(cacheDir, "darwin_sdk.txt"), []byte(sdk+"\n"), 0o644)
	}
	return sdk
}

func tryDirectDarwinLink(goarch, cacheDir string, objs []string, runtimeObj string, extraLibs []string, outputPath string) (bool, error) {
	sdk := resolveDarwinSDK(cacheDir)
	if sdk == "" {
		return false, nil
	}
	if _, err := os.Stat("/usr/bin/ld"); err != nil {
		return false, nil
	}
	ldArch := "arm64"
	if goarch == "amd64" {
		ldArch = "x86_64"
	}
	args := []string{
		"-arch", ldArch,
		"-platform_version", "macos", "14.0.0", "14.0.0",
		"-syslibroot", sdk,
	}
	// Translate pure linker flags; fall back to clang if any compiler-only flag appears.
	for i := 0; i < len(extraLibs); i++ {
		f := extraLibs[i]
		if f == "" || f == "-lm" || f == "-lpthread" || f == "-ldl" {
			continue // Re-exported by libSystem on macOS.
		}
		if f == "-framework" && i+1 < len(extraLibs) {
			args = append(args, "-framework", extraLibs[i+1])
			i++
			continue
		}
		if strings.HasPrefix(f, "-Wl,") {
			parts := strings.Split(strings.TrimPrefix(f, "-Wl,"), ",")
			args = append(args, parts...)
			continue
		}
		if strings.HasPrefix(f, "-l") || strings.HasPrefix(f, "-L") || strings.HasPrefix(f, "-F") ||
			strings.HasSuffix(f, ".o") || strings.HasSuffix(f, ".a") || strings.HasSuffix(f, ".dylib") {
			args = append(args, f)
			continue
		}
		// Unrecognized compiler driver flag (e.g. -fsanitize, -stdlib): fall back to clang.
		return false, nil
	}
	args = append(args, objs...)
	if runtimeObj != "" {
		args = append(args, runtimeObj)
	}
	args = append(args, "-lSystem", "-o", outputPath)
	cmd := exec.Command("/usr/bin/ld", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return true, fmt.Errorf("driver: link failed: %v\n%s", err, string(out))
	}
	return true, nil
}

func linkCArchive(objs []string, runtimeObj, outputPath string, exports []string) error {
	arBin, err := exec.LookPath("ar")
	if err != nil {
		if p, perr := findLLDTool("llvm-ar"); perr == nil {
			arBin = p
		} else {
			return fmt.Errorf("driver: ar/llvm-ar not found for -buildmode=c-archive")
		}
	}
	allInputs := append([]string(nil), objs...)
	if runtimeObj != "" {
		allInputs = append(allInputs, runtimeObj)
	}
	var flatObjs []string
	var cleanupDirs []string
	defer func() {
		for _, d := range cleanupDirs {
			_ = os.RemoveAll(d)
		}
	}()
	for _, inp := range allInputs {
		if strings.HasSuffix(inp, ".a") {
			// Flatten static archive inputs (e.g. modular parallel C runtime .a)
			// into their member .o files so the resulting c-archive is directly linkable.
			absArc, aerr := filepath.Abs(inp)
			if aerr != nil {
				absArc = inp
			}
			extDir, merr := os.MkdirTemp("", "llgo2-ar-extract-*")
			if merr != nil {
				return fmt.Errorf("driver: create archive extract dir: %w", merr)
			}
			cleanupDirs = append(cleanupDirs, extDir)
			xcmd := exec.Command(arBin, "x", absArc)
			xcmd.Dir = extDir
			if xout, xerr := xcmd.CombinedOutput(); xerr != nil {
				return fmt.Errorf("driver: ar extract %s failed: %v\n%s", inp, xerr, string(xout))
			}
			entries, rerr := os.ReadDir(extDir)
			if rerr != nil {
				return fmt.Errorf("driver: read extracted archive dir: %w", rerr)
			}
			for _, de := range entries {
				if !de.IsDir() && strings.HasSuffix(de.Name(), ".o") {
					flatObjs = append(flatObjs, filepath.Join(extDir, de.Name()))
				}
			}
			continue
		}
		flatObjs = append(flatObjs, inp)
	}
	_ = os.Remove(outputPath)
	args := append([]string{"rcs", outputPath}, flatObjs...)
	cmd := exec.Command(arBin, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("driver: ar failed: %v\n%s", err, string(out))
	}
	if len(exports) > 0 || strings.HasSuffix(outputPath, ".a") {
		hdrPath := strings.TrimSuffix(outputPath, filepath.Ext(outputPath)) + ".h"
		var hb strings.Builder
		hb.WriteString("#ifndef LLGO2_C_ARCHIVE_H\n#define LLGO2_C_ARCHIVE_H\n#include <stdint.h>\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n")
		for _, sym := range exports {
			if sym != "" {
				fmt.Fprintf(&hb, "/* export: %s */\n", sym)
			}
		}
		hb.WriteString("#ifdef __cplusplus\n}\n#endif\n#endif\n")
		_ = os.WriteFile(hdrPath, []byte(hb.String()), 0o644)
	}
	return nil
}

func linkCShared(spec *target.Spec, cacheDir string, objs []string, runtimeObj string, extraLibs []string, outputPath string, hasCCallback bool) error {
	if hasCCallback {
		if metaObj, cleanupMeta, merr := cfence.BuildStaticMetadataObj(spec, cacheDir, objs, runtimeObj, extraLibs); merr == nil && metaObj != "" {
			defer cleanupMeta()
			objs = append(append([]string(nil), objs...), metaObj)
		}
	}
	var args []string
	if spec != nil && spec.GOOS == "darwin" {
		args = append(args, "-dynamiclib", "-Wl,-undefined,dynamic_lookup")
	} else {
		args = append(args, "-shared")
	}
	args = append(args, objs...)
	if runtimeObj != "" {
		args = append(args, runtimeObj)
	}
	if spec != nil && spec.GOOS == "linux" {
		args = append(args, "-Wl,--as-needed", "-lm", "-Wl,--no-as-needed")
	} else {
		args = append(args, "-lm")
	}
	for _, f := range extraLibs {
		// Drop executable stack-size / gc flags incompatible with shared libs on some linkers.
		if strings.Contains(f, "-stack_size") || f == "-Wl,-dead_strip" {
			continue
		}
		args = append(args, f)
	}
	args = append(args, "-o", outputPath)
	if out, err := execClangLink(args); err != nil {
		return fmt.Errorf("driver: shared library link failed: %v\n%s", err, string(out))
	}
	return nil
}

func linkObjects(spec *target.Spec, objs []string, runtimeC string, extraLibs []string, outputPath string) error {
	args := append([]string(nil), objs...)
	if runtimeC != "" {
		args = append(args, runtimeC)
	}
	if spec != nil && spec.GOOS == "linux" {
		args = append(args, "-Wl,--as-needed", "-lm", "-Wl,--no-as-needed")
	} else {
		args = append(args, "-lm")
	}
	args = append(args, extraLibs...)
	args = append(args, "-o", outputPath)
	if out, err := execClangLink(args); err != nil {
		return fmt.Errorf("driver: link failed: %v\n%s", err, string(out))
	}
	return nil
}

func formatClangRspArg(arg string) string {
	s := strings.ReplaceAll(arg, `\`, `/`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func formatClangRsp(args []string) string {
	var b strings.Builder
	for _, arg := range args {
		b.WriteString(formatClangRspArg(arg))
		b.WriteByte('\n')
	}
	return b.String()
}

func shouldUseClangRsp(goos string, args []string) bool {
	if goos == "windows" {
		return true
	}
	total := 0
	for _, a := range args {
		total += len(a) + 1
	}
	return total > 8192
}

func execClangLink(args []string) ([]byte, error) {
	if !shouldUseClangRsp(runtime.GOOS, args) {
		return exec.Command("clang", args...).CombinedOutput()
	}
	rspFile, err := os.CreateTemp("", "llgo2-link-*.rsp")
	if err != nil {
		return exec.Command("clang", args...).CombinedOutput()
	}
	rspPath := rspFile.Name()
	defer os.Remove(rspPath)
	content := formatClangRsp(args)
	if _, err := rspFile.WriteString(content); err != nil {
		rspFile.Close()
		return exec.Command("clang", args...).CombinedOutput()
	}
	if err := rspFile.Close(); err != nil {
		return exec.Command("clang", args...).CombinedOutput()
	}
	return exec.Command("clang", "@"+rspPath).CombinedOutput()
}

// buildStdlibRuntimeHooksObj synthesizes the tiny weak-linkage GOROOT hooks
// (internal/cpu.__llgo2_init, sysctl wrappers, internal/bytealg.MakeNoZero) as
// a backend-agnostic Core-IR MIR Unit so LLVM, Tier-0, and future backends
// (e.g. Kova) compile them through the same Backend.CompileUnit path without
// emitting raw LLVM IR text.
func buildStdlibRuntimeHooksObj(be backend.Backend, spec *target.Spec, opts backend.Options, tmpDir string) (string, error) {
	if be == nil || spec == nil || spec.GoWordSize != 8 {
		return "", nil
	}
	const (
		tidVoid        hir.TypeID = 1
		tidBool        hir.TypeID = 2
		tidU8          hir.TypeID = 3
		tidI32         hir.TypeID = 4
		tidI64         hir.TypeID = 5
		tidUnsafePtr   hir.TypeID = 6
		tidString      hir.TypeID = 7
		tidSliceU8     hir.TypeID = 8
		tidTupleI32I32 hir.TypeID = 9
	)
	types := []hir.TypeDesc{
		{}, // 0: invalid
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeUint8, Size: 1, Align: 1},
		{Kind: hir.TypeInt32, Size: 4, Align: 4},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeUnsafePtr, Size: int64(spec.PointerSize), Align: int64(spec.PointerSize)},
		{Kind: hir.TypeString, Size: 16, Align: 8},
		{Kind: hir.TypeSlice, Elem: tidU8, Size: 24, Align: 8},
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: tidI32, Offset: 0}, {Type: tidI32, Offset: 4}}, Size: 8, Align: 4},
	}

	var globals []backend.GlobalDecl
	decls := []backend.FuncDecl{
		{Sym: "__llgo2_sysctl_i32", CallConv: cabi.CallConvC, IsExternal: true, ParamTypes: []hir.TypeID{tidUnsafePtr, tidI64, tidUnsafePtr}, ResultTypes: []hir.TypeID{tidI32}},
		{Sym: "__llgo2_sysctl_bytes", CallConv: cabi.CallConvC, IsExternal: true, ParamTypes: []hir.TypeID{tidUnsafePtr, tidI64, tidUnsafePtr, tidI64}, ResultTypes: []hir.TypeID{tidI32}},
		{Sym: "__llgo2_godebug_env", CallConv: cabi.CallConvC, IsExternal: true, ParamTypes: []hir.TypeID{tidUnsafePtr, tidUnsafePtr}},
		{Sym: "__llgo2_make_nozero", CallConv: cabi.CallConvC, IsExternal: true, ParamTypes: []hir.TypeID{tidUnsafePtr, tidI64}},
		{Sym: "internal/cpu.Initialize", CallConv: cabi.CallConvGo, IsExternal: true, ParamTypes: []hir.TypeID{tidString}},
		{Sym: "internal/cpu.__llgo2_init", CallConv: cabi.CallConvGo, Weak: true, Synthetic: true},
		{Sym: "internal/cpu.sysctlbynameInt32", CallConv: cabi.CallConvGo, Weak: true, Synthetic: true, ParamTypes: []hir.TypeID{tidSliceU8}, ResultTypes: []hir.TypeID{tidI32, tidI32}},
		{Sym: "internal/cpu.getsysctlbyname", CallConv: cabi.CallConvGo, Weak: true, Synthetic: true, ParamTypes: []hir.TypeID{tidSliceU8}, ResultTypes: []hir.TypeID{tidI32, tidI32}},
		{Sym: "internal/cpu.sysctlbynameBytes", CallConv: cabi.CallConvGo, Weak: true, Synthetic: true, ParamTypes: []hir.TypeID{tidSliceU8, tidSliceU8}, ResultTypes: []hir.TypeID{tidI32}},
		{Sym: "internal/bytealg.MakeNoZero", CallConv: cabi.CallConvGo, Weak: true, Synthetic: true, ParamTypes: []hir.TypeID{tidI64}, ResultTypes: []hir.TypeID{tidSliceU8}},
	}

	// 1. define weak void @"internal/cpu.__llgo2_init"()
	fnInit := mir.NewFunc("internal/cpu.__llgo2_init", spec)
	curBlk := mir.BlockID(0)
	curMem := mir.ValueID(0)
	if spec.GOOS == "linux" && spec.GOARCH == "arm64" {
		globals = append(globals, backend.GlobalDecl{
			Sym:        "internal/cpu.HWCap",
			Type:       tidI64,
			IsExternal: true,
			ExternWeak: true,
		})
		decls = append(decls, backend.FuncDecl{
			Sym:         "__llgo2_linux_hwcap",
			CallConv:    cabi.CallConvC,
			IsExternal:  true,
			ResultTypes: []hir.TypeID{tidI64},
		})
		setBlk := fnInit.NewBlock("set_hwcap")
		doBlk := fnInit.NewBlock("do_init")
		hwAddr := fnInit.Emit(0, mir.OpGlobalAddr, tidUnsafePtr, 0, "internal/cpu.HWCap", 0, 0)
		nilPtr := fnInit.Emit(0, mir.OpConstNil, tidUnsafePtr, 0, "", 0, 0)
		hasHW := fnInit.Emit(0, mir.OpCmpNeq, tidBool, 0, "", 0, 0, hwAddr, nilPtr)
		fnInit.SetBranch(0, hasHW, setBlk, doBlk)

		hwVal := fnInit.Emit(setBlk, mir.OpForeignCall, tidI64, 0, "__llgo2_linux_hwcap", mir.FlagNonBlocking, 0, curMem)
		setMem := fnInit.Emit(setBlk, mir.OpStore, tidVoid, 0, "", 0, 0, hwAddr, hwVal, hwVal)
		fnInit.SetJump(setBlk, doBlk)

		curBlk = doBlk
		curMem = fnInit.Emit(doBlk, mir.OpPhi, tidVoid, 0, "", mir.FlagIsMem, 0, curMem, setMem)
	}
	dp := fnInit.Emit(curBlk, mir.OpAlloc, tidUnsafePtr, 0, "dp", mir.FlagIsMem, 0, mir.ValueID(0))
	dl := fnInit.Emit(curBlk, mir.OpAlloc, tidI64, 0, "dl", mir.FlagIsMem, 0, mir.ValueID(0))
	curMem = fnInit.Emit(curBlk, mir.OpForeignCall, tidVoid, 0, "__llgo2_godebug_env", mir.FlagNonBlocking, 0, dp, dl, curMem)
	pVal := fnInit.Emit(curBlk, mir.OpLoad, tidUnsafePtr, 0, "", 0, 0, dp, curMem)
	lVal := fnInit.Emit(curBlk, mir.OpLoad, tidI64, 0, "", 0, 0, dl, curMem)
	sVal := fnInit.Emit(curBlk, mir.OpPackTuple, tidString, 0, "", 0, 0, pVal, lVal)
	curMem = fnInit.Emit(curBlk, mir.OpCall, tidVoid, 0, "internal/cpu.Initialize", 0, 0, sVal, curMem)
	fnInit.SetReturn(curBlk, mir.NoValue, curMem)

	// 2. define weak { i32, i32 } @"internal/cpu.sysctlbynameInt32"(%llgo2.slice %name)
	fnSysI32 := mir.NewFunc("internal/cpu.sysctlbynameInt32", spec)
	fnSysI32.ParamTypes = []hir.TypeID{tidSliceU8}
	fnSysI32.ResultTypes = []hir.TypeID{tidI32, tidI32}
	{
		m := mir.ValueID(0)
		name := fnSysI32.Emit(0, mir.OpParam, tidSliceU8, 0, "name", 0, 0)
		valSlot := fnSysI32.Emit(0, mir.OpAlloc, tidI32, 0, "val", mir.FlagIsMem, 0, m)
		np := fnSysI32.Emit(0, mir.OpFieldExtract, tidUnsafePtr, 0, "", 0, 0, name)
		nl := fnSysI32.Emit(0, mir.OpFieldExtract, tidI64, 1, "", 0, 0, name)
		rc := fnSysI32.Emit(0, mir.OpForeignCall, tidI32, 0, "__llgo2_sysctl_i32", mir.FlagNonBlocking, 0, np, nl, valSlot, m)
		v := fnSysI32.Emit(0, mir.OpLoad, tidI32, 0, "", 0, 0, valSlot, rc)
		ret := fnSysI32.Emit(0, mir.OpPackTuple, tidTupleI32I32, 0, "", 0, 0, rc, v)
		fnSysI32.SetReturn(0, ret, rc)
	}

	// 3. define weak { i32, i32 } @"internal/cpu.getsysctlbyname"(%llgo2.slice %name)
	fnGetSys := mir.NewFunc("internal/cpu.getsysctlbyname", spec)
	fnGetSys.ParamTypes = []hir.TypeID{tidSliceU8}
	fnGetSys.ResultTypes = []hir.TypeID{tidI32, tidI32}
	{
		name := fnGetSys.Emit(0, mir.OpParam, tidSliceU8, 0, "name", 0, 0)
		res := fnGetSys.Emit(0, mir.OpCall, tidTupleI32I32, 0, "internal/cpu.sysctlbynameInt32", 0, 0, name, mir.ValueID(0))
		fnGetSys.SetReturn(0, res, res)
	}

	// 4. define weak i32 @"internal/cpu.sysctlbynameBytes"(%llgo2.slice %name, %llgo2.slice %out)
	fnSysBytes := mir.NewFunc("internal/cpu.sysctlbynameBytes", spec)
	fnSysBytes.ParamTypes = []hir.TypeID{tidSliceU8, tidSliceU8}
	fnSysBytes.ResultTypes = []hir.TypeID{tidI32}
	{
		name := fnSysBytes.Emit(0, mir.OpParam, tidSliceU8, 0, "name", 0, 0)
		out := fnSysBytes.Emit(0, mir.OpParam, tidSliceU8, 1, "out", 0, 0)
		np := fnSysBytes.Emit(0, mir.OpFieldExtract, tidUnsafePtr, 0, "", 0, 0, name)
		nl := fnSysBytes.Emit(0, mir.OpFieldExtract, tidI64, 1, "", 0, 0, name)
		op := fnSysBytes.Emit(0, mir.OpFieldExtract, tidUnsafePtr, 0, "", 0, 0, out)
		ol := fnSysBytes.Emit(0, mir.OpFieldExtract, tidI64, 1, "", 0, 0, out)
		rc := fnSysBytes.Emit(0, mir.OpForeignCall, tidI32, 0, "__llgo2_sysctl_bytes", mir.FlagNonBlocking, 0, np, nl, op, ol, mir.ValueID(0))
		fnSysBytes.SetReturn(0, rc, rc)
	}

	// 5. define weak %llgo2.slice @"internal/bytealg.MakeNoZero"(i64 %n)
	fnMakeNZ := mir.NewFunc("internal/bytealg.MakeNoZero", spec)
	fnMakeNZ.ParamTypes = []hir.TypeID{tidI64}
	fnMakeNZ.ResultTypes = []hir.TypeID{tidSliceU8}
	{
		m := mir.ValueID(0)
		n := fnMakeNZ.Emit(0, mir.OpParam, tidI64, 0, "n", 0, 0)
		tmp := fnMakeNZ.Emit(0, mir.OpAlloc, tidSliceU8, 0, "tmp", mir.FlagIsMem|mir.FlagNoZeroInit, 0, m)
		m = fnMakeNZ.Emit(0, mir.OpForeignCall, tidVoid, 0, "__llgo2_make_nozero", mir.FlagNonBlocking, 0, tmp, n, m)
		res := fnMakeNZ.Emit(0, mir.OpLoad, tidSliceU8, 0, "", 0, 0, tmp, m)
		fnMakeNZ.SetReturn(0, res, m)
	}

	unit := &backend.Unit{
		PkgPath:         "llgo2_stdlib_hooks",
		Target:          spec,
		Types:           types,
		Globals:         globals,
		Decls:           decls,
		Funcs:           []*mir.Func{fnInit, fnSysI32, fnGetSys, fnSysBytes, fnMakeNZ},
		RTTILowered:     true,
		OpsLowered:      true,
		CABILowered:     true,
		DeferLowered:    true,
		GCShadowLowered: true,
	}
	o := opts
	o.EmitObject = true
	o.EmitBitcode = false
	o.EmitIR = false
	res, err := be.CompileUnit(unit, o)
	if err != nil {
		return "", err
	}
	p := filepath.Join(tmpDir, "rt_hooks.o")
	if err := os.WriteFile(p, res.Object, 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// extractDarwinFrameworks scans Go source files for //go:cgo_import_dynamic
// directives referencing macOS system frameworks and returns deduplicated
// `-framework <Name>` linker flags (e.g. CoreFoundation, Security for crypto/x509).
func extractDarwinFrameworks(sources []frontend.SourceFile) []string {
	seen := make(map[string]bool)
	var flags []string
	const marker = ".framework/"
	for _, sf := range sources {
		if !strings.Contains(sf.Src, "cgo_import_dynamic") || !strings.Contains(sf.Src, marker) {
			continue
		}
		for _, line := range strings.Split(sf.Src, "\n") {
			if !strings.Contains(line, "cgo_import_dynamic") {
				continue
			}
			idx := strings.Index(line, marker)
			if idx <= 0 {
				continue
			}
			slash := strings.LastIndexByte(line[:idx], '/')
			if slash < 0 || slash+1 >= idx {
				continue
			}
			fw := line[slash+1 : idx]
			if fw != "" && !seen[fw] {
				seen[fw] = true
				flags = append(flags, "-framework", fw)
			}
		}
	}
	return flags
}

// lexicalReadyPackageOrder returns pkgs ordered in Go 1.21+ lexical ready order
// (Kahn's topological sort breaking ties by lexicographically smallest import path,
// with runtime and its transitive dependencies initialized first as in Go runtime.main).
func lexicalReadyPackageOrder(pkgs []*PackageFiles) []*PackageFiles {
	if len(pkgs) <= 1 {
		return pkgs
	}
	byPath := make(map[string]*PackageFiles, len(pkgs))
	for _, pf := range pkgs {
		byPath[pf.ImportPath] = pf
	}
	// Mark runtime and its transitive dependencies so runtime always initializes first.
	rtDep := make(map[string]bool)
	var markRT func(p string)
	markRT = func(p string) {
		if rtDep[p] {
			return
		}
		pf, ok := byPath[p]
		if !ok {
			return
		}
		rtDep[p] = true
		for _, imp := range pf.Imports {
			markRT(imp)
		}
	}
	markRT("runtime")

	inDeg := make(map[string]int, len(pkgs))
	dependents := make(map[string][]string, len(pkgs))
	for _, pf := range pkgs {
		seen := make(map[string]bool, len(pf.Imports))
		for _, imp := range pf.Imports {
			if imp == pf.ImportPath || seen[imp] {
				continue
			}
			if _, ok := byPath[imp]; !ok {
				continue
			}
			seen[imp] = true
			inDeg[pf.ImportPath]++
			dependents[imp] = append(dependents[imp], pf.ImportPath)
		}
	}
	var ready []string
	for _, pf := range pkgs {
		if inDeg[pf.ImportPath] == 0 {
			ready = append(ready, pf.ImportPath)
		}
	}
	lessReady := func(a, b string) bool {
		if rtDep[a] != rtDep[b] {
			return rtDep[a]
		}
		return a < b
	}
	out := make([]*PackageFiles, 0, len(pkgs))
	emitted := make(map[string]bool, len(pkgs))
	for len(ready) > 0 {
		bestIdx := 0
		for i := 1; i < len(ready); i++ {
			if lessReady(ready[i], ready[bestIdx]) {
				bestIdx = i
			}
		}
		cur := ready[bestIdx]
		ready = append(ready[:bestIdx], ready[bestIdx+1:]...)
		emitted[cur] = true
		out = append(out, byPath[cur])
		for _, dep := range dependents[cur] {
			inDeg[dep]--
			if inDeg[dep] == 0 {
				ready = append(ready, dep)
			}
		}
	}
	if len(out) < len(pkgs) {
		for _, pf := range pkgs {
			if !emitted[pf.ImportPath] {
				out = append(out, pf)
			}
		}
	}
	return out
}

// extractAsmGlobalDefs scans Plan 9 assembly files in a package for GLOBL symbol
// definitions (e.g. `GLOBL ·smallIntAsm(SB),RODATA,$8`) and returns the canonical
// Go package-qualified symbol names so the Go compiler emits `extern` references
// instead of duplicate zero-initialized definitions.
func extractAsmGlobalDefs(pkgPath string, asmFiles []frontend.SourceFile) map[string]bool {
	var out map[string]bool
	for _, af := range asmFiles {
		lines := strings.Split(af.Src, "\n")
		for _, raw := range lines {
			line := strings.TrimSpace(raw)
			if !strings.HasPrefix(line, "GLOBL ") && !strings.HasPrefix(line, "GLOBL\t") {
				continue
			}
			rest := strings.TrimSpace(line[len("GLOBL"):])
			sbIdx := strings.Index(rest, "(SB)")
			if sbIdx <= 0 {
				continue
			}
			sym := strings.TrimSpace(rest[:sbIdx])
			if strings.HasPrefix(sym, "·") {
				sym = pkgPath + "." + strings.TrimPrefix(sym, "·")
			} else if strings.HasPrefix(sym, "\u00b7") {
				sym = pkgPath + "." + strings.TrimPrefix(sym, "\u00b7")
			} else {
				sym = strings.ReplaceAll(sym, "·", ".")
			}
			if sym != "" {
				if out == nil {
					out = make(map[string]bool)
				}
				out[sym] = true
			}
		}
	}
	return out
}

func resolveFirmwareFormat(spec *target.Spec, outputPath string) string {
	if spec == nil || !spec.Embedded || outputPath == "" {
		return ""
	}
	switch strings.ToLower(filepath.Ext(outputPath)) {
	case ".bin":
		if strings.HasPrefix(strings.ToLower(spec.BinaryFormat), "esp32") {
			return strings.ToLower(spec.BinaryFormat)
		}
		return "bin"
	case ".hex":
		return "hex"
	case ".uf2":
		return "uf2"
	case ".zip":
		return "zip"
	case ".img":
		if strings.HasPrefix(strings.ToLower(spec.BinaryFormat), "esp32") {
			return strings.ToLower(spec.BinaryFormat) + "-img"
		}
		return "esp32c3-img"
	default:
		return ""
	}
}

func postProcessWasmArtifacts(req BuildModuleRequest) error {
	if req.DebugArtifactMode == "" && req.PclntabMode == "" {
		return nil
	}
	wasmPath := req.OutputPath
	switch ext := strings.ToLower(filepath.Ext(wasmPath)); ext {
	case ".js", ".mjs", ".html":
		cand := strings.TrimSuffix(wasmPath, ext) + ".wasm"
		if _, err := os.Stat(cand); err == nil {
			wasmPath = cand
		}
	}
	raw, err := os.ReadFile(wasmPath)
	if err != nil {
		return err
	}
	if req.PclntabMode == "external" {
		loadMode := req.PclntabLoad
		if loadMode == "" {
			loadMode = "lazy"
		}
		sc, err := wasmpack.BuildPclntabSidecar(raw, loadMode)
		if err != nil {
			return fmt.Errorf("driver: build external pclntab: %w", err)
		}
		sidecarPath := wasmPath + ".pclntab"
		if err := os.WriteFile(sidecarPath, sc.Encode(), 0o644); err != nil {
			return fmt.Errorf("driver: write external pclntab %q: %w", sidecarPath, err)
		}
		jsLoaderPath := wasmPath + ".pclntab.js"
		js := wasmpack.RenderPclntabJSLoader(filepath.Base(sidecarPath), loadMode)
		if err := os.WriteFile(jsLoaderPath, []byte(js), 0o644); err != nil {
			return fmt.Errorf("driver: write external pclntab loader %q: %w", jsLoaderPath, err)
		}
	}
	switch req.DebugArtifactMode {
	case "external":
		debugPath := strings.TrimSuffix(wasmPath, ".wasm") + ".debug.wasm"
		deployed, debugMod, err := wasmpack.ExternalizeDWARF(raw, filepath.Base(debugPath))
		if err != nil {
			return fmt.Errorf("driver: externalize Wasm DWARF: %w", err)
		}
		if err := os.WriteFile(debugPath, debugMod, 0o644); err != nil {
			return fmt.Errorf("driver: write external debug Wasm %q: %w", debugPath, err)
		}
		if err := os.WriteFile(wasmPath, deployed, 0o644); err != nil {
			return fmt.Errorf("driver: write deployed Wasm %q: %w", wasmPath, err)
		}
	case "none":
		stripped, err := wasmpack.StripDWARF(raw)
		if err != nil {
			return fmt.Errorf("driver: strip Wasm DWARF: %w", err)
		}
		if err := os.WriteFile(wasmPath, stripped, 0o644); err != nil {
			return fmt.Errorf("driver: write stripped Wasm %q: %w", wasmPath, err)
		}
	}
	return nil
}

// isBitcodeFile returns true if path begins with raw LLVM bitcode ('B','C',0xc0,0xde)
// or Darwin/ELF LLVM bitcode wrapper (0xde,0xc0,0x17,0x0b).
func isBitcodeFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	n, err := f.Read(hdr[:])
	if err != nil || n < 4 {
		return false
	}
	if hdr[0] == 'B' && hdr[1] == 'C' && hdr[2] == 0xc0 && hdr[3] == 0xde {
		return true
	}
	if hdr[0] == 0xde && hdr[1] == 0xc0 && hdr[2] == 0x17 && hdr[3] == 0x0b {
		return true
	}
	return false
}

// isKBCFile returns true if path begins with Kova KBC v1 magic ('K','B','C',0).
func isKBCFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	n, err := f.Read(hdr[:])
	if err != nil || n < 4 {
		return false
	}
	return hdr[0] == 'K' && hdr[1] == 'B' && hdr[2] == 'C' && hdr[3] == 0
}
