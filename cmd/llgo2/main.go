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
	if sub == "-h" || sub == "-help" || sub == "--help" || sub == "help" {
		usage()
		return
	}
	switch sub {
	case "version":
		runVersionCmd(os.Args[2:])
		return
	case "env":
		runEnvCmd(os.Args[2:])
		return
	case "clean":
		runCleanCmd(os.Args[2:])
		return
	case "fmt", "doc", "mod", "work", "fix", "generate", "get", "list", "vet":
		runGoPassthrough(sub, os.Args[2:])
		return
	case "tool":
		if len(os.Args) >= 3 && os.Args[2] == "compile" {
			runToolCompile(os.Args[3:])
			return
		}
		runGoPassthrough(sub, os.Args[2:])
		return
	}

	rawArgs := os.Args[2:]
	if chdir, rem, err := extractPreDirFlag(rawArgs); err != nil {
		fatal(err)
	} else if chdir != "" {
		if cerr := os.Chdir(chdir); cerr != nil {
			fatal(cerr)
		}
		rawArgs = rem
	}
	if sub == "build" || sub == "run" || sub == "test" || sub == "install" {
		var err error
		rawArgs, err = prependGOFLAGS(rawArgs)
		if err != nil {
			fatal(err)
		}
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
	asmFlagsFlag := fs.String("asmflags", "", "accepted for go CLI compatibility")
	modFlag := fs.String("mod", "", "module download mode: readonly, vendor, or mod")
	modFileFlag := fs.String("modfile", "", "alternate go.mod file path")
	modCacheRWFlag := fs.Bool("modcacherw", false, "leave newly-created directories in module cache read-write")
	overlayFlag := fs.String("overlay", "", "JSON file describing a build file overlay")
	buildModeFlag := fs.String("buildmode", "", "build mode: default, exe, c-archive, c-shared")
	forceRebuild := fs.Bool("a", false, "force rebuilding of already up-to-date packages")
	dryRunFlag := fs.Bool("n", false, "print commands but do not run them")
	xTraceFlag := fs.Bool("x", false, "print build commands")
	vPkgFlag := fs.Bool("v", false, "print package names as they are compiled")
	workKeepFlag := fs.Bool("work", false, "print temporary work directory and do not delete it")
	pJobsFlag := fs.Int("p", 0, "number of programs/packages to build in parallel")
	raceFlag := fs.Bool("race", false, "enable data race detection (unsupported)")
	_ = fs.Bool("trimpath", false, "accepted for go CLI compatibility")
	_ = asmFlagsFlag
	_ = modCacheRWFlag
	var testC *bool
	var testShort *bool
	var testRun *string
	var testCount *int
	var testParallel *int
	var testBench *string
	var testBenchTime *string
	var testBenchMem *bool
	if sub == "test" {
		testC = fs.Bool("c", false, "compile the test binary but do not run it")
		testShort = fs.Bool("short", false, "run shorter tests")
		testRun = fs.String("run", "", "run only tests matching pattern")
		testCount = fs.Int("count", 1, "run each test n times")
		testParallel = fs.Int("parallel", 0, "allow parallel execution of tests")
		testBench = fs.String("bench", "", "run benchmarks matching regular expression")
		testBenchTime = fs.String("benchtime", "", "run each benchmark for duration t")
		testBenchMem = fs.Bool("benchmem", false, "print memory allocations for benchmarks")
	}
	_ = fs.Parse(rawArgs)
	if *pJobsFlag > 0 {
		runtime.GOMAXPROCS(*pJobsFlag)
	}
	if *raceFlag {
		fatal(fmt.Errorf("-race is not supported yet by llgo2"))
	}
	overlayMap, err := loadOverlayFile(*overlayFlag)
	if err != nil {
		fatal(err)
	}
	srcArg := "."
	if fs.NArg() >= 1 {
		srcArg = fs.Arg(0)
	} else if sub != "test" && sub != "build" && sub != "install" {
		usage()
		os.Exit(2)
	}
	goosEnv := runtime.GOOS
	if v := os.Getenv("GOOS"); v != "" {
		goosEnv = v
	}
	goarchEnv := runtime.GOARCH
	if v := os.Getenv("GOARCH"); v != "" {
		goarchEnv = v
	}
	spec, err := target.Resolve(goosEnv, goarchEnv, *namedTarget)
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
	if *dryRunFlag {
		resolveDryRunDesc(sub, srcArg, *outPath, spec, opt)
		return
	}
	if *workKeepFlag {
		fmt.Fprintf(os.Stderr, "WORK=%s\n", resolveCacheDir())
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
	if primary != nil && llvm.FindExternalXtensaClang() != "" {
		be.RegisterArch("xtensa", "llvm-22-xtensa-handoff", primary)
	}
	defer be.Close()

	floatToUint32Sat := strings.Contains(*gcFlagsFlag, "converthash=qy")
	stringOverrides, fieldTrackSym := driver.ParseLDFlags(*ldFlagsFlag)
	extraLibs := strings.Fields(os.Getenv("CGO_LDFLAGS"))
	rtPath := findRuntimeC()
	if sub == "test" {
		cacheDir := resolveCacheDir()
		var testArgs []string
		if vPkgFlag != nil && *vPkgFlag {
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
		if testBench != nil && *testBench != "" {
			testArgs = append(testArgs, "-test.bench="+*testBench)
		}
		if testBenchTime != nil && *testBenchTime != "" {
			testArgs = append(testArgs, "-test.benchtime="+*testBenchTime)
		}
		if testBenchMem != nil && *testBenchMem {
			testArgs = append(testArgs, "-test.benchmem")
		}
		if fs.NArg() > 1 {
			testArgs = append(testArgs, fs.Args()[1:]...)
		}
		wd, _ := os.Getwd()
		patterns := []string{srcArg}
		if fs.NArg() > 1 && !strings.HasPrefix(fs.Arg(1), "-") {
			// Check for multiple package args (only when no test binary args).
		}
		var expanded []string
		for _, p := range patterns {
			dirs, perr := expandPackagePattern(wd, p, true)
			if perr != nil {
				fatal(perr)
			}
			expanded = append(expanded, dirs...)
		}
		overallExit := 0
		for _, pkgDir := range expanded {
			if *xTraceFlag {
				fmt.Fprintf(os.Stderr, "llgo2 test %s\n", pkgDir)
			}
			res, err := driver.TestModule(driver.TestModuleRequest{
				PkgDir:          pkgDir,
				GOROOT:          resolveGOROOT(),
				Target:          spec,
				Backend:         be,
				Opts:            backend.Options{OptLevel: opt, EmitObject: true, EnableLTO: *ltoFlag, DebugInfo: *debugFlag, FloatToUint32Sat: floatToUint32Sat, PGOProfile: pgoProfile, PGOGenDir: *pgoGenFlag},
				CacheDir:        cacheDir,
				Overlay:         overlayMap,
				ModFile:         *modFileFlag,
				ModMode:         *modFlag,
				ForceRebuild:    *forceRebuild,
				VerbosePkgs:     *vPkgFlag,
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
				overallExit = res.ExitCode
			}
		}
		if overallExit != 0 {
			os.Exit(overallExit)
		}
		return
	}
	baseModOpts := moduleCmdOpts{
		spec:             spec,
		be:               be,
		opt:              opt,
		enableLTO:        *ltoFlag,
		pgoProfile:       pgoProfile,
		pgoGenDir:        *pgoGenFlag,
		debugInfo:        *debugFlag,
		floatToUint32Sat: floatToUint32Sat,
		stringOverrides:  stringOverrides,
		fieldTrackSym:    fieldTrackSym,
		rtPath:           rtPath,
		extraLibs:        extraLibs,
		overlay:          overlayMap,
		modFile:          *modFileFlag,
		modMode:          *modFlag,
		buildMode:        *buildModeFlag,
		forceRebuild:     *forceRebuild,
		verbosePkgs:      *vPkgFlag,
		traceX:           *xTraceFlag,
	}

	if sub == "install" {
		wd, _ := os.Getwd()
		pkgDirs, perr := expandPackagePattern(wd, srcArg, false)
		if perr != nil {
			fatal(perr)
		}
		gobin := resolveGOBIN()
		if gobin == "" {
			fatal(fmt.Errorf("cannot determine GOBIN or GOPATH for install"))
		}
		for _, pd := range pkgDirs {
			absPD, aerr := filepath.Abs(pd)
			if aerr != nil {
				absPD = pd
			}
			exeName := filepath.Base(absPD) + targetExeSuffix(spec)
			dest := filepath.Join(gobin, exeName)
			tmpOut, terr := os.MkdirTemp("", "llgo2-install-*")
			if terr != nil {
				fatal(terr)
			}
			tmpBin := filepath.Join(tmpOut, exeName)
			cmdOpts := baseModOpts
			cmdOpts.sub = "build"
			cmdOpts.dir = pd
			cmdOpts.outPath = tmpBin
			runModuleCmd(cmdOpts)
			if cerr := copyExecutableFile(tmpBin, dest); cerr != nil {
				_ = os.RemoveAll(tmpOut)
				fatal(cerr)
			}
			_ = os.RemoveAll(tmpOut)
		}
		return
	}
	if sub != "ir" && sub != "obj" {
		if sub == "build" && (srcArg == "..." || srcArg == "./..." || strings.HasSuffix(srcArg, "/...")) {
			wd, _ := os.Getwd()
			pkgDirs, perr := expandPackagePattern(wd, srcArg, false)
			if perr != nil {
				fatal(perr)
			}
			for _, pd := range pkgDirs {
				absPD, _ := filepath.Abs(pd)
				pkgOut := *outPath
				if pkgOut != "" {
					if st, err := os.Stat(pkgOut); (err == nil && st.IsDir()) || strings.HasSuffix(pkgOut, string(os.PathSeparator)) {
						pkgOut = filepath.Join(pkgOut, filepath.Base(absPD)+targetExeSuffix(spec))
					}
				} else {
					pkgOut = filepath.Base(absPD) + targetExeSuffix(spec)
				}
				cmdOpts := baseModOpts
				cmdOpts.sub = "build"
				cmdOpts.dir = pd
				cmdOpts.outPath = pkgOut
				cmdOpts.oBin, cmdOpts.oHex, cmdOpts.oUF2, cmdOpts.oImg = *oBin, *oHex, *oUF2, *oImg
				runModuleCmd(cmdOpts)
			}
			return
		}
		if st, err := os.Stat(srcArg); err == nil && st.IsDir() {
			var extraArgs []string
			if fs.NArg() > 1 {
				extraArgs = fs.Args()[1:]
			}
			targetOut := *outPath
			if sub == "build" && targetOut != "" {
				if ost, oerr := os.Stat(targetOut); (oerr == nil && ost.IsDir()) || strings.HasSuffix(targetOut, string(os.PathSeparator)) {
					absDir, _ := filepath.Abs(srcArg)
					targetOut = filepath.Join(targetOut, filepath.Base(absDir)+targetExeSuffix(spec))
				}
			}
			cmdOpts := baseModOpts
			cmdOpts.sub = sub
			cmdOpts.dir = srcArg
			cmdOpts.outPath = targetOut
			cmdOpts.oBin, cmdOpts.oHex, cmdOpts.oUF2, cmdOpts.oImg = *oBin, *oHex, *oUF2, *oImg
			cmdOpts.progArgs = extraArgs
			runModuleCmd(cmdOpts)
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
			cmdOpts := baseModOpts
			cmdOpts.sub = sub
			cmdOpts.dir = dir
			cmdOpts.goFiles = goFiles
			cmdOpts.outPath = *outPath
			cmdOpts.oBin, cmdOpts.oHex, cmdOpts.oUF2, cmdOpts.oImg = *oBin, *oHex, *oUF2, *oImg
			cmdOpts.progArgs = progArgs
			runModuleCmd(cmdOpts)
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

type moduleCmdOpts struct {
	sub, dir         string
	goFiles          []string
	outPath          string
	oBin, oHex       string
	oUF2, oImg       string
	spec             *target.Spec
	be               backend.Backend
	opt              backend.OptLevel
	enableLTO        bool
	pgoProfile       string
	pgoGenDir        string
	debugInfo        bool
	floatToUint32Sat bool
	stringOverrides  map[string]string
	fieldTrackSym    string
	rtPath           string
	extraLibs        []string
	progArgs         []string
	overlay          map[string]string
	modFile          string
	modMode          string
	buildMode        string
	forceRebuild     bool
	verbosePkgs      bool
	traceX           bool
}

func runModuleCmd(o moduleCmdOpts) {
	if o.traceX {
		fmt.Fprintf(os.Stderr, "llgo2 %s -O%d -buildmode=%s %s\n", o.sub, o.opt, o.buildMode, o.dir)
	}
	cacheDir := resolveCacheDir()
	var binPath string
	hasExtraFW := o.oBin != "" || o.oHex != "" || o.oUF2 != "" || o.oImg != ""
	var extraFWTmp string
	if o.sub == "run" {
		tmp, err := os.MkdirTemp("", "llgo2-modrun-*")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		binPath = filepath.Join(tmp, "prog")
		if o.spec != nil && o.spec.WasmProvider == "gojs" {
			binPath = filepath.Join(tmp, "prog.wasm")
		} else if o.spec != nil && (o.spec.WasmProvider == "emscripten" || o.spec.WasmProfile == target.WasmJ32 || o.spec.WasmProfile == target.WasmJ64) {
			binPath = filepath.Join(tmp, "prog.js")
		} else if o.spec != nil && o.spec.IsWasm() {
			binPath = filepath.Join(tmp, "prog.wasm")
		} else if o.spec != nil && o.spec.Embedded {
			binPath = filepath.Join(tmp, "prog.elf")
		}
	} else {
		if o.outPath == "" && hasExtraFW && o.spec != nil && o.spec.Embedded {
			var err error
			extraFWTmp, err = os.MkdirTemp("", "llgo2-fwelf-*")
			if err != nil {
				fatal(err)
			}
			defer os.RemoveAll(extraFWTmp)
			binPath = filepath.Join(extraFWTmp, "firmware.elf")
		} else {
			if o.outPath == "" {
				o.outPath = "a.out"
			}
			binPath = o.outPath
		}
	}
	_, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  o.dir,
		EntryPkg:   ".",
		EntryFiles: o.goFiles,
		GOROOT:     resolveGOROOT(),
		Target:     o.spec,
		Backend:    o.be,
		Opts: backend.Options{
			OptLevel:         o.opt,
			EmitObject:       true,
			EnableLTO:        o.enableLTO,
			PGOProfile:       o.pgoProfile,
			PGOGenDir:        o.pgoGenDir,
			FunctionSections: o.opt == backend.OptOz || o.opt == backend.OptOs || o.spec.Embedded || o.spec.IsWasm(),
			DebugInfo:        o.debugInfo,
			FloatToUint32Sat: o.floatToUint32Sat,
		},
		CacheDir:        cacheDir,
		Overlay:         o.overlay,
		ModFile:         o.modFile,
		ModMode:         o.modMode,
		BuildMode:       o.buildMode,
		ForceRebuild:    o.forceRebuild,
		VerbosePkgs:     o.verbosePkgs,
		RuntimeC:        o.rtPath,
		ExtraLibs:       o.extraLibs,
		OutputPath:      binPath,
		StringOverrides: o.stringOverrides,
		FieldTrackSym:   o.fieldTrackSym,
	})
	if err != nil {
		fatal(err)
	}
	if o.sub == "build" && hasExtraFW && o.spec != nil && o.spec.Embedded {
		binFmt := "bin"
		if strings.HasPrefix(strings.ToLower(o.spec.BinaryFormat), "esp32") {
			binFmt = strings.ToLower(o.spec.BinaryFormat)
		}
		if o.oBin != "" {
			if err := firmware.ConvertELF(binPath, o.oBin, binFmt, o.spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
		if o.oHex != "" {
			if err := firmware.ConvertELF(binPath, o.oHex, "hex", o.spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
		if o.oUF2 != "" {
			if err := firmware.ConvertELF(binPath, o.oUF2, "uf2", o.spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
		if o.oImg != "" {
			imgFmt := "esp32c3-img"
			if strings.HasPrefix(strings.ToLower(o.spec.BinaryFormat), "esp32") {
				imgFmt = strings.ToLower(o.spec.BinaryFormat) + "-img"
			}
			if err := firmware.ConvertELF(binPath, o.oImg, imgFmt, o.spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
	}
	if o.sub == "run" {
		cmd := execTargetCmd(o.spec, binPath, o.progArgs)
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
			args := make([]string, 0, len(progArgs)+3)
			if exec.Command("node", "--experimental-wasm-exnref", "-e", "").Run() == nil {
				args = append(args, "--experimental-wasm-exnref")
			}
			args = append(args, runnerPath, binPath)
			args = append(args, progArgs...)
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
	fmt.Fprintln(os.Stderr, `usage: llgo2 <command> [arguments]

Commands:
  build      compile packages and dependencies (-o, -C, -mod, -overlay, -buildmode, -O, -target)
  run        compile and run Go program
  install    compile and install packages to GOBIN
  test       compile and run tests (-v, -run, -bench, -benchmem, -count, -c, -short)
  ir         emit LLVM IR for single-file package
  obj        emit object file for single-file package
  clean      remove object files and cached build artifacts (-cache, -testcache, -modcache)
  env        print Go and LLGo2 environment information (-json)
  version    print LLGo2 version
  tool       run specified toolchain tool (compile, ...)
  fmt, doc, mod, work, fix, generate, get, list, vet
             delegated cleanly to Go toolchain with active GOROOT/env`)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "llgo2:", err)
	os.Exit(1)
}
