package driver

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/driver/native"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func compileLLGoFiles(pkgDir string, spec *directive.FilesSpec, targetFP, cacheDir, tmpDir string) ([]string, error) {
	extraFlags, err := native.ExpandFlags(spec.CFlags)
	if err != nil {
		return nil, err
	}
	var nativeCache string
	if cacheDir != "" {
		nativeCache = filepath.Join(cacheDir, "native")
	}
	objs := make([]string, 0, len(spec.Files))
	for _, rel := range spec.Files {
		srcPath := filepath.Join(pkgDir, filepath.FromSlash(rel))
		obj, _, err := native.CompileUnit(native.CompileRequest{
			WorkDir:    pkgDir,
			SourcePath: srcPath,
			Flags:      extraFlags,
			TargetFP:   targetFP,
			CacheDir:   nativeCache,
			TempDir:    tmpDir,
		})
		if err != nil {
			return nil, err
		}
		objs = append(objs, obj)
	}
	return objs, nil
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
	if spec != nil && spec.GOOS == "darwin" && (spec.GOARCH == "arm64" || spec.GOARCH == "amd64") {
		if runtimeC == "" || strings.HasSuffix(runtimeC, ".o") || strings.HasSuffix(runtimeC, ".a") {
			if tried, err := tryDirectDarwinLink(spec.GOARCH, cacheDir, objs, runtimeC, extraLibs, outputPath); tried {
				return err
			}
		}
	}
	return linkObjects(objs, runtimeC, extraLibs, outputPath)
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

func linkObjects(objs []string, runtimeC string, extraLibs []string, outputPath string) error {
	args := append([]string(nil), objs...)
	if runtimeC != "" {
		args = append(args, runtimeC)
	}
	args = append(args, "-lm")
	args = append(args, extraLibs...)
	args = append(args, "-o", outputPath)
	cmd := exec.Command("clang", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("driver: link failed: %v\n%s", err, string(out))
	}
	return nil
}


func buildStdlibRuntimeHooksObj(llComp backend.LLCompiler, spec *target.Spec, opts backend.Options, tmpDir string) (string, error) {
	if spec == nil || spec.GoWordSize != 8 {
		return "", nil
	}
	const hooksIR = `
%llgo2.slice = type { ptr, i64, i64 }

declare i32 @__llgo2_sysctl_i32(ptr, i64, ptr)
declare i32 @__llgo2_sysctl_bytes(ptr, i64, ptr, i64)
declare void @__llgo2_make_nozero(ptr, i64)
declare void @"internal/cpu.Initialize"({ ptr, i64 })

define weak void @"internal/cpu.__llgo2_init"() {
entry:
  call void @"internal/cpu.Initialize"({ ptr, i64 } zeroinitializer)
  ret void
}

define weak { i32, i32 } @"internal/cpu.sysctlbynameInt32"(%llgo2.slice %name) {
entry:
  %val = alloca i32, align 4
  store i32 0, ptr %val, align 4
  %np = extractvalue %llgo2.slice %name, 0
  %nl = extractvalue %llgo2.slice %name, 1
  %rc = call i32 @__llgo2_sysctl_i32(ptr %np, i64 %nl, ptr %val)
  %v = load i32, ptr %val, align 4
  %r0 = insertvalue { i32, i32 } undef, i32 %rc, 0
  %r1 = insertvalue { i32, i32 } %r0, i32 %v, 1
  ret { i32, i32 } %r1
}

define weak i32 @"internal/cpu.sysctlbynameBytes"(%llgo2.slice %name, %llgo2.slice %out) {
entry:
  %np = extractvalue %llgo2.slice %name, 0
  %nl = extractvalue %llgo2.slice %name, 1
  %op = extractvalue %llgo2.slice %out, 0
  %ol = extractvalue %llgo2.slice %out, 1
  %rc = call i32 @__llgo2_sysctl_bytes(ptr %np, i64 %nl, ptr %op, i64 %ol)
  ret i32 %rc
}

define weak %llgo2.slice @"internal/bytealg.MakeNoZero"(i64 %n) {
entry:
  %tmp = alloca %llgo2.slice, align 8
  call void @__llgo2_make_nozero(ptr %tmp, i64 %n)
  %res = load %llgo2.slice, ptr %tmp, align 8
  ret %llgo2.slice %res
}
`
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
