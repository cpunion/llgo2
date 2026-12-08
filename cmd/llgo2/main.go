// Command llgo2 is the CLI entrypoint for the LLGo2 compiler.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/router"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/driver/firmware"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	if sub == "tool" && len(os.Args) >= 3 && os.Args[2] == "compile" {
		runToolCompile(os.Args[3:])
		return
	}
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	outPath := fs.String("o", "", "output executable path")
	oBin := fs.String("obin", "", "emit embedded raw/ESP firmware .bin image")
	oHex := fs.String("ohex", "", "emit embedded Intel HEX .hex firmware image")
	oUF2 := fs.String("ouf2", "", "emit embedded UF2 .uf2 firmware image")
	oImg := fs.String("oimg", "", "emit embedded 4 MiB ESP flash .img image")
	goVer := fs.String("gover", "go1.27", "Go language version (go1.20-go1.28)")
	optFlag := fs.String("O", "0", "optimization level: 0, 1, 2, 3, s, z")
	ltoFlag := fs.Bool("lto", false, "enable joint C + Go ThinLTO via in-process LLVM 22 LTO")
	pgoFlag := fs.String("pgo", "auto", "LLVM .profdata PGO profile: auto (default.pgo), off, or path")
	pgoGenFlag := fs.String("pgo-gen", "", "directory for LLVM PGO instrumentation .profraw output")
	debugFlag := fs.Bool("g", false, "emit DWARF debug information")
	namedTarget := fs.String("target", "", "named target profile (e.g. wasi, esp32c3, cortex-m4)")
	backendFlag := fs.String("backend", "auto", "codegen backend: auto, llvm, tier0")
	tagsFlag := fs.String("tags", "", "comma- or space-separated list of additional build tags")
	gcFlagsFlag := fs.String("gcflags", "", "accepted for go CLI compatibility")
	ldFlagsFlag := fs.String("ldflags", "", "accepted for go CLI compatibility")
	_ = fs.Bool("trimpath", false, "accepted for go CLI compatibility")
	var testC *bool
	var testV *bool
	var testShort *bool
	var testRun *string
	var testCount *int
	var testParallel *int
	if sub == "test" {
		testC = fs.Bool("c", false, "compile the test binary but do not run it")
		testV = fs.Bool("v", false, "verbose test output")
		testShort = fs.Bool("short", false, "run shorter tests")
		testRun = fs.String("run", "", "run only tests matching pattern")
		testCount = fs.Int("count", 1, "run each test n times")
		testParallel = fs.Int("parallel", 0, "allow parallel execution of tests")
	}
	_ = fs.Parse(os.Args[2:])
	srcArg := "."
	if fs.NArg() >= 1 {
		srcArg = fs.Arg(0)
	} else if sub != "test" {
		usage()
		os.Exit(2)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, *namedTarget)
	if err != nil {
		fatal(err)
	}
	if *tagsFlag != "" {
		for _, field := range strings.FieldsFunc(*tagsFlag, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if field != "" {
				spec.BuildTags = append(spec.BuildTags, field)
				if field == "nogc" {
					spec.DefaultGC = target.GCNoGC
				}
			}
		}
	}
	pgoProfile := resolvePGOProfile(*pgoFlag, srcArg)
	opt := parseOpt(*optFlag)
	if (*ltoFlag || pgoProfile != "" || *pgoGenFlag != "") && opt == backend.OptO0 {
		opt = backend.OptO2
	}
	mode := router.Mode(*backendFlag)
	var primary backend.Backend
	if mode != router.ModeTier0 {
		primary, err = llvm.New(spec, opt, opt > backend.OptO0 && !*debugFlag)
		if err != nil {
			fatal(err)
		}
	}
	be := router.New(mode, primary, "llvm-22")
	defer be.Close()

	floatToUint32Sat := strings.Contains(*gcFlagsFlag, "converthash=qy")
	stringOverrides, fieldTrackSym := driver.ParseLDFlags(*ldFlagsFlag)
	extraLibs := strings.Fields(os.Getenv("CGO_LDFLAGS"))
	rtPath := findRuntimeC()
	if sub == "test" {
		cacheDir := resolveCacheDir()
		var testArgs []string
		if testV != nil && *testV {
			testArgs = append(testArgs, "-test.v")
		}
		if testShort != nil && *testShort {
			testArgs = append(testArgs, "-test.short")
		}
		if testRun != nil && *testRun != "" {
			testArgs = append(testArgs, "-test.run="+*testRun)
		}
		if testCount != nil && *testCount > 0 {
			testArgs = append(testArgs, fmt.Sprintf("-test.count=%d", *testCount))
		}
		if testParallel != nil && *testParallel > 0 {
			testArgs = append(testArgs, fmt.Sprintf("-test.parallel=%d", *testParallel))
		}
		if fs.NArg() > 1 {
			testArgs = append(testArgs, fs.Args()[1:]...)
		}
		res, err := driver.TestModule(driver.TestModuleRequest{
			PkgDir:          srcArg,
			GOROOT:          resolveGOROOT(),
			Target:          spec,
			Backend:         be,
			Opts:            backend.Options{OptLevel: opt, EmitObject: true, EnableLTO: *ltoFlag, DebugInfo: *debugFlag, FloatToUint32Sat: floatToUint32Sat, PGOProfile: pgoProfile, PGOGenDir: *pgoGenFlag},
			CacheDir:        cacheDir,
			RuntimeC:        rtPath,
			ExtraLibs:       extraLibs,
			Args:            testArgs,
			CompileOnly:     testC != nil && *testC,
			OutputPath:      *outPath,
			StringOverrides: stringOverrides,
			FieldTrackSym:   fieldTrackSym,
		})
		if err != nil {
			fatal(err)
		}
		fmt.Print(res.Output)
		if res.ExitCode != 0 {
			os.Exit(res.ExitCode)
		}
		return
	}
	if sub != "ir" && sub != "obj" {
		if st, err := os.Stat(srcArg); err == nil && st.IsDir() {
			runModuleCmd(sub, srcArg, nil, *outPath, *oBin, *oHex, *oUF2, *oImg, spec, be, opt, *ltoFlag, pgoProfile, *pgoGenFlag, *debugFlag, floatToUint32Sat, stringOverrides, fieldTrackSym, rtPath, extraLibs, fs.Args()[1:])
			return
		}
		if strings.HasSuffix(srcArg, ".go") {
			var goFiles []string
			var progArgs []string
			args := fs.Args()
			i := 0
			for i < len(args) && strings.HasSuffix(args[i], ".go") {
				goFiles = append(goFiles, args[i])
				i++
			}
			if i < len(args) {
				progArgs = args[i:]
			}
			dir := filepath.Dir(goFiles[0])
			runModuleCmd(sub, dir, goFiles, *outPath, *oBin, *oHex, *oUF2, *oImg, spec, be, opt, *ltoFlag, pgoProfile, *pgoGenFlag, *debugFlag, floatToUint32Sat, stringOverrides, fieldTrackSym, rtPath, extraLibs, progArgs)
			return
		}
	}

	srcBytes, err := os.ReadFile(srcArg)
	if err != nil {
		fatal(err)
	}
	req := driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: *goVer,
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: srcArg, Src: string(srcBytes)}},
		Backend:   be,
		RuntimeC:  rtPath,
		ExtraLibs: extraLibs,
		Opts: backend.Options{
			OptLevel:         opt,
			EmitIR:           sub == "ir",
			EmitObject:       sub != "ir",
			FunctionSections: sub == "obj" && (opt == backend.OptOz || opt == backend.OptOs),
			DebugInfo:        *debugFlag,
			FloatToUint32Sat: floatToUint32Sat,
			PGOProfile:       pgoProfile,
			PGOGenDir:        *pgoGenFlag,
		},
	}

	switch sub {
	case "ir":
		res, err := driver.CompilePackage(req)
		if err != nil {
			fatal(err)
		}
		fmt.Print(res.IR)
	case "obj":
		res, err := driver.CompilePackage(req)
		if err != nil {
			fatal(err)
		}
		if *outPath == "" {
			*outPath = "a.o"
		}
		if err := os.WriteFile(*outPath, res.Object, 0o644); err != nil {
			fatal(err)
		}
	case "build":
		if *outPath == "" {
			*outPath = "a.out"
		}
		req.OutputPath = *outPath
		if _, err := driver.BuildExecutable(req); err != nil {
			fatal(err)
		}
	case "run":
		tmp, err := os.MkdirTemp("", "llgo2-run-*")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		bin := filepath.Join(tmp, "prog")
		req.OutputPath = bin
		if _, err := driver.BuildExecutable(req); err != nil {
			fatal(err)
		}
		cmd := exec.Command(bin, fs.Args()[1:]...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				os.Exit(ee.ExitCode())
			}
			fatal(err)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func parseOpt(s string) backend.OptLevel {
	switch s {
	case "1":
		return backend.OptO1
	case "2":
		return backend.OptO2
	case "3":
		return backend.OptO3
	case "s":
		return backend.OptOs
	case "z":
		return backend.OptOz
	default:
		return backend.OptO0
	}
}

func findRuntimeC() string {
	candidates := []string{
		"runtime/c/llgo2_rt.c",
		"../runtime/c/llgo2_rt.c",
	}
	if root := os.Getenv("LLGO2_ROOT"); root != "" {
		candidates = append([]string{filepath.Join(root, "runtime/c/llgo2_rt.c")}, candidates...)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "runtime", "c", "llgo2_rt.c"))
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func resolveGOROOT() string {
	if g := os.Getenv("GOROOT"); g != "" {
		return g
	}
	return runtime.GOROOT()
}

func resolveCacheDir() string {
	if c := os.Getenv("LLGO2_CACHE"); c != "" {
		return c
	}
	cacheDir, _ := os.UserCacheDir()
	if cacheDir != "" {
		return filepath.Join(cacheDir, "llgo2", "build-cache")
	}
	return ""
}

func runModuleCmd(sub, dir string, goFiles []string, outPath, oBin, oHex, oUF2, oImg string, spec *target.Spec, be backend.Backend, opt backend.OptLevel, enableLTO bool, pgoProfile, pgoGenDir string, debugInfo, floatToUint32Sat bool, stringOverrides map[string]string, fieldTrackSym, rtPath string, extraLibs, progArgs []string) {
	cacheDir := resolveCacheDir()
	var binPath string
	hasExtraFW := oBin != "" || oHex != "" || oUF2 != "" || oImg != ""
	var extraFWTmp string
	if sub == "run" {
		tmp, err := os.MkdirTemp("", "llgo2-modrun-*")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		binPath = filepath.Join(tmp, "prog")
		if spec != nil && spec.WasmProvider == "gojs" {
			binPath = filepath.Join(tmp, "prog.wasm")
		} else if spec != nil && (spec.WasmProvider == "emscripten" || spec.WasmProfile == target.WasmJ32 || spec.WasmProfile == target.WasmJ64) {
			binPath = filepath.Join(tmp, "prog.js")
		} else if spec != nil && spec.IsWasm() {
			binPath = filepath.Join(tmp, "prog.wasm")
		} else if spec != nil && spec.Embedded {
			binPath = filepath.Join(tmp, "prog.elf")
		}
	} else {
		if outPath == "" && hasExtraFW && spec != nil && spec.Embedded {
			var err error
			extraFWTmp, err = os.MkdirTemp("", "llgo2-fwelf-*")
			if err != nil {
				fatal(err)
			}
			defer os.RemoveAll(extraFWTmp)
			binPath = filepath.Join(extraFWTmp, "firmware.elf")
		} else {
			if outPath == "" {
				outPath = "a.out"
			}
			binPath = outPath
		}
	}
	_, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:       dir,
		EntryPkg:        ".",
		EntryFiles:      goFiles,
		GOROOT:          resolveGOROOT(),
		Target:          spec,
		Backend:         be,
		Opts: backend.Options{
			OptLevel:         opt,
			EmitObject:       true,
			EnableLTO:        enableLTO,
			PGOProfile:       pgoProfile,
			PGOGenDir:        pgoGenDir,
			FunctionSections: opt == backend.OptOz || opt == backend.OptOs || spec.Embedded || spec.IsWasm(),
			DebugInfo:        debugInfo,
			FloatToUint32Sat: floatToUint32Sat,
		},
		CacheDir:        cacheDir,
		RuntimeC:        rtPath,
		ExtraLibs:       extraLibs,
		OutputPath:      binPath,
		StringOverrides: stringOverrides,
		FieldTrackSym:   fieldTrackSym,
	})
	if err != nil {
		fatal(err)
	}
	if sub == "build" && hasExtraFW && spec != nil && spec.Embedded {
		binFmt := "bin"
		if strings.HasPrefix(strings.ToLower(spec.BinaryFormat), "esp32") {
			binFmt = strings.ToLower(spec.BinaryFormat)
		}
		if oBin != "" {
			if err := firmware.ConvertELF(binPath, oBin, binFmt, spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
		if oHex != "" {
			if err := firmware.ConvertELF(binPath, oHex, "hex", spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
		if oUF2 != "" {
			if err := firmware.ConvertELF(binPath, oUF2, "uf2", spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
		if oImg != "" {
			imgFmt := "esp32c3-img"
			if strings.HasPrefix(strings.ToLower(spec.BinaryFormat), "esp32") {
				imgFmt = strings.ToLower(spec.BinaryFormat) + "-img"
			}
			if err := firmware.ConvertELF(binPath, oImg, imgFmt, spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
	}
	if sub == "run" {
		cmd := execTargetCmd(spec, binPath, progArgs)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				os.Exit(ee.ExitCode())
			}
			fatal(err)
		}
	}
}

func execTargetCmd(spec *target.Spec, binPath string, progArgs []string) *exec.Cmd {
	if spec != nil && spec.IsWasm() {
		if spec.WasmProvider == "gojs" {
			runnerPath := filepath.Join(filepath.Dir(binPath), "gojs_runner.cjs")
			_ = os.WriteFile(runnerPath, []byte(driver.GoJSRunnerScript), 0o644)
			args := append([]string{runnerPath, binPath}, progArgs...)
			return exec.Command("node", args...)
		}
		if spec.WasmProvider == "emscripten" || spec.WasmProfile == target.WasmJ32 || spec.WasmProfile == target.WasmJ64 {
			args := append([]string{binPath}, progArgs...)
			return exec.Command("node", args...)
		}
		args := append([]string{"run", binPath}, progArgs...)
		return exec.Command("wasmtime", args...)
	}
	if spec != nil && spec.Embedded {
		if strings.HasPrefix(spec.Triple, "thumb") || strings.HasPrefix(spec.Triple, "arm") {
			return exec.Command("qemu-system-arm",
				"-M", "mps2-an386", "-cpu", "cortex-m4",
				"-semihosting-config", "enable=on,target=native",
				"-nographic", "-monitor", "none", "-serial", "none",
				"-kernel", binPath)
		}
		if strings.HasPrefix(spec.Triple, "riscv32") {
			return exec.Command("qemu-system-riscv32",
				"-M", "virt", "-bios", "none",
				"-nographic", "-monitor", "none",
				"-kernel", binPath)
		}
	}
	return exec.Command(binPath, progArgs...)
}

func resolvePGOProfile(flagVal, srcArg string) string {
	v := strings.TrimSpace(flagVal)
	if v == "" || v == "off" {
		return ""
	}
	if v != "auto" {
		return v
	}
	dir := srcArg
	if st, err := os.Stat(srcArg); err == nil {
		if !st.IsDir() {
			dir = filepath.Dir(srcArg)
		}
	} else {
		dir = "."
	}
	cand := filepath.Join(dir, "default.pgo")
	if st, err := os.Stat(cand); err == nil && !st.IsDir() {
		return cand
	}
	return ""
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: llgo2 <build|run|test|ir|obj> [-o out] [-O 0|2|s|z] [-g] [-gover go1.27] [-target name] [-backend auto|llvm|tier0] <file.go|dir>")
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "llgo2:", err)
	os.Exit(1)
}
