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
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/driver/native"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func isCXXSourcePath(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".cpp", ".cc", ".cxx", ".mm":
		return true
	}
	return false
}

func compileLLGoFiles(pkgDir string, spec *directive.FilesSpec, targetOS, targetFP, cacheDir, tmpDir string, enableLTO bool) ([]string, bool, error) {
	extraFlags, err := native.ExpandFlags(spec.CFlags)
	if err != nil {
		return nil, false, err
	}
	if enableLTO {
		extraFlags = append([]string{"-flto=thin", "-O2"}, extraFlags...)
	}
	var nativeCache string
	if cacheDir != "" {
		nativeCache = filepath.Join(cacheDir, "native")
	}
	objs := make([]string, 0, len(spec.Files))
	hasCXX := false
	for _, rel := range spec.Files {
		srcPath := filepath.Join(pkgDir, filepath.FromSlash(rel))
		if isCXXSourcePath(srcPath) {
			hasCXX = true
		}
		obj, _, err := native.CompileUnit(native.CompileRequest{
			WorkDir:    pkgDir,
			SourcePath: srcPath,
			Flags:      extraFlags,
			TargetOS:   targetOS,
			TargetFP:   targetFP,
			CacheDir:   nativeCache,
			TempDir:    tmpDir,
		})
		if err != nil {
			return nil, false, err
		}
		objs = append(objs, obj)
	}
	return objs, hasCXX, nil
}

func collectNativeFiles(dir string) map[string][]byte {
	wrapDir := filepath.Join(dir, "_wrap")
	entries, err := os.ReadDir(wrapDir)
	if err != nil {
		return nil
	}
	out := make(map[string][]byte)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(wrapDir, e.Name())); err == nil {
			out[e.Name()] = data
		}
	}
	return out
}

func linkObjectsForTarget(spec *target.Spec, cacheDir string, objs []string, runtimeC string, extraLibs []string, outputPath string) error {
	if spec != nil && spec.IsWasm() {
		return linkWasmTarget(spec, objs, runtimeC, extraLibs, outputPath)
	}
	if spec != nil && spec.Embedded {
		return linkEmbeddedTarget(spec, objs, runtimeC, extraLibs, outputPath)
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
	candidates := []string{
		"/opt/homebrew/opt/lld@22/bin/" + name,
		"/opt/homebrew/bin/" + name,
		"/usr/local/opt/lld@22/bin/" + name,
		"/usr/lib/llvm-22/bin/" + name,
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("driver: %s not found in PATH or Homebrew lld@22", name)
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
	for _, c := range []string{
		"/opt/homebrew/opt/llvm@22/bin/clang",
		"/usr/local/opt/llvm@22/bin/clang",
		"/usr/lib/llvm-22/bin/clang",
	} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	if p, err := exec.LookPath("clang"); err == nil {
		return p
	}
	return ""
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

func linkCShared(spec *target.Spec, objs []string, runtimeObj string, extraLibs []string, outputPath string) error {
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


func buildStdlibRuntimeHooksObj(llComp backend.LLCompiler, spec *target.Spec, opts backend.Options, tmpDir string) (string, error) {
	if spec == nil || spec.GoWordSize != 8 {
		return "", nil
	}
	ptrAlign := spec.PointerSize
	if ptrAlign <= 0 {
		ptrAlign = 8
	}
	hwcapDecl := ""
	hwcapBody := ""
	if spec.GOOS == "linux" && spec.GOARCH == "arm64" {
		hwcapDecl = "declare i64 @__llgo2_linux_hwcap()\n@\"internal/cpu.HWCap\" = extern_weak global i64\n"
		hwcapBody = `  %has_hwcap = icmp ne ptr @"internal/cpu.HWCap", null
  br i1 %has_hwcap, label %set_hwcap, label %do_init
set_hwcap:
  %hw = call i64 @__llgo2_linux_hwcap()
  store i64 %hw, ptr @"internal/cpu.HWCap", align 8
  br label %do_init
do_init:
`
	}
	hooksIR := fmt.Sprintf(`
%%llgo2.slice = type { ptr, i64, i64 }

declare i32 @__llgo2_sysctl_i32(ptr, i64, ptr)
declare i32 @__llgo2_sysctl_bytes(ptr, i64, ptr, i64)
declare void @__llgo2_godebug_env(ptr, ptr)
declare void @__llgo2_make_nozero(ptr, i64)
declare void @"internal/cpu.Initialize"({ ptr, i64 })
%s
define weak void @"internal/cpu.__llgo2_init"() {
entry:
%s  %%dp = alloca ptr, align %d
  %%dl = alloca i64, align 8
  store ptr null, ptr %%dp, align %d
  store i64 0, ptr %%dl, align 8
  call void @__llgo2_godebug_env(ptr %%dp, ptr %%dl)
  %%p = load ptr, ptr %%dp, align %d
  %%l = load i64, ptr %%dl, align 8
  %%s0 = insertvalue { ptr, i64 } undef, ptr %%p, 0
  %%s1 = insertvalue { ptr, i64 } %%s0, i64 %%l, 1
  call void @"internal/cpu.Initialize"({ ptr, i64 } %%s1)
  ret void
}

define weak { i32, i32 } @"internal/cpu.sysctlbynameInt32"(%%llgo2.slice %%name) {
entry:
  %%val = alloca i32, align 4
  store i32 0, ptr %%val, align 4
  %%np = extractvalue %%llgo2.slice %%name, 0
  %%nl = extractvalue %%llgo2.slice %%name, 1
  %%rc = call i32 @__llgo2_sysctl_i32(ptr %%np, i64 %%nl, ptr %%val)
  %%v = load i32, ptr %%val, align 4
  %%r0 = insertvalue { i32, i32 } undef, i32 %%rc, 0
  %%r1 = insertvalue { i32, i32 } %%r0, i32 %%v, 1
  ret { i32, i32 } %%r1
}

define weak { i32, i32 } @"internal/cpu.getsysctlbyname"(%%llgo2.slice %%name) {
entry:
  %%res = call { i32, i32 } @"internal/cpu.sysctlbynameInt32"(%%llgo2.slice %%name)
  ret { i32, i32 } %%res
}

define weak i32 @"internal/cpu.sysctlbynameBytes"(%%llgo2.slice %%name, %%llgo2.slice %%out) {
entry:
  %%np = extractvalue %%llgo2.slice %%name, 0
  %%nl = extractvalue %%llgo2.slice %%name, 1
  %%op = extractvalue %%llgo2.slice %%out, 0
  %%ol = extractvalue %%llgo2.slice %%out, 1
  %%rc = call i32 @__llgo2_sysctl_bytes(ptr %%np, i64 %%nl, ptr %%op, i64 %%ol)
  ret i32 %%rc
}

define weak %%llgo2.slice @"internal/bytealg.MakeNoZero"(i64 %%n) {
entry:
  %%tmp = alloca %%llgo2.slice, align 8
  call void @__llgo2_make_nozero(ptr %%tmp, i64 %%n)
  %%res = load %%llgo2.slice, ptr %%tmp, align 8
  ret %%llgo2.slice %%res
}
`, hwcapDecl, hwcapBody, ptrAlign, ptrAlign, ptrAlign)
	o := opts
	o.EmitObject = true
	res, err := llComp.CompileLL(hooksIR, o)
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
