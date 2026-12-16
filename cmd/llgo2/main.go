// Command llgo2 is the CLI entrypoint for the LLGo2 compiler.
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/router"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/driver/firmware"
	"github.com/xgo-dev/llgo2/driver/flash"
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
	case "bug":
		runBugCmd(os.Args[2:])
		return
	case "monitor":
		runMonitorCmd(os.Args[2:])
		return
	case "gdb":
		runGDBCmd(os.Args[2:])
		return
	case "lldb":
		runLLDBCmd(os.Args[2:])
		return
	case "debug":
		runDebugCmd(os.Args[2:])
		return
	case "fmt", "doc", "mod", "work":
		runGoPassthrough(sub, os.Args[2:])
		return
	case "fix", "generate", "get", "list", "vet":
		runGoBuildPassthrough(sub, os.Args[2:])
		return
	case "tool":
		runToolCmd(os.Args[2:])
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

	cf, err := parseCLIBuildFlags(sub, rawArgs)
	if err != nil {
		fatal(err)
	}
	if cf.pJobsFlag > 0 {
		runtime.GOMAXPROCS(cf.pJobsFlag)
	}
	overlayMap, err := loadOverlayFile(cf.overlayFlag)
	if err != nil {
		fatal(err)
	}

	srcArg := "."
	if len(cf.pkgArgs) >= 1 {
		srcArg = cf.pkgArgs[0]
	} else if sub != "test" && sub != "build" && sub != "install" && sub != "cmptest" && sub != "flash" {
		usage()
		os.Exit(2)
	}

	spec, err := resolveTargetSpec(currentGOOS(), currentGOARCH(), cf.namedTarget)
	if err != nil {
		fatal(err)
	}
	if err := target.ApplyArchEnv(spec); err != nil {
		fatal(err)
	}
	if cf.tagsFlag != "" {
		for _, field := range strings.FieldsFunc(cf.tagsFlag, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if field != "" {
				spec.BuildTags = append(spec.BuildTags, field)
				if field == "nogc" {
					spec.DefaultGC = target.GCNoGC
				}
			}
		}
	}

	if sub == "test" && (cf.testCPUProfile != "" || cf.testMemProfile != "" || cf.testBlockProfile != "" || cf.testMutexProfile != "" || cf.testTrace != "") {
		if spec.IsWasm() || spec.Embedded {
			fatal(fmt.Errorf("-cpuprofile/-memprofile/-blockprofile/-mutexprofile/-trace are not supported on %s/%s targets", spec.GOOS, spec.GOARCH))
		}
	}
	sanitizer := ""
	if cf.raceFlag {
		sanitizer = "thread"
	} else if cf.asanFlag {
		sanitizer = "address"
	}
	if sanitizer != "" {
		if spec.IsWasm() || spec.Embedded || (spec.GOOS != "darwin" && spec.GOOS != "linux") {
			flagName := "-asan"
			if cf.raceFlag {
				flagName = "-race"
			}
			fatal(fmt.Errorf("%s is only supported on native darwin/linux targets (got %s/%s)", flagName, spec.GOOS, spec.GOARCH))
		}
	}
	if cf.pclntabLoad != "lazy" && (!spec.IsWasm() || cf.pclntabMode != "external") {
		fatal(fmt.Errorf("-pclntab-load=%s requires a Wasm target with -pclntab=external", cf.pclntabLoad))
	}

	trace := newBuildTrace(cf.debugTrace)
	defer func() {
		if err := trace.flush(); err != nil {
			fmt.Fprintf(os.Stderr, "llgo2: write -debug-trace: %v\n", err)
		}
	}()

	pgoProfile := resolvePGOProfile(cf.pgoFlag, srcArg)
	opt := resolveOptLevel(cf, pgoProfile)
	if cf.dryRunFlag {
		resolveDryRunDesc(sub, srcArg, cf.outPath, spec, opt)
		return
	}
	if cf.workKeepFlag {
		fmt.Fprintf(os.Stderr, "WORK=%s\n", resolveCacheDir())
	}

	debugInfo := cf.debugFlag && !cf.ldSpec.StripDebug && cf.wasmStrip != "debug" && cf.wasmStrip != "all"
	mode := router.Mode(cf.backendFlag)
	var primary backend.Backend
	if mode != router.ModeTier0 && !strings.EqualFold(string(mode), "kova") {
		primary, err = llvm.New(spec, opt, opt > backend.OptO0 && !debugInfo)
		if err != nil {
			fatal(err)
		}
	}
	be := router.New(mode, primary, "llvm-22")
	be.RegisterNamed("kova", kova.New(spec))
	if primary != nil && llvm.FindExternalXtensaClang() != "" {
		be.RegisterArch("xtensa", "llvm-22-xtensa-handoff", primary)
	}
	defer be.Close()

	var extraLibs []string
	extraLibs = append(extraLibs, strings.Fields(os.Getenv("CGO_LDFLAGS"))...)
	extraLibs = append(extraLibs, cf.ldSpec.ExtLDFlags...)
	if cf.ldSpec.StripSym && !spec.IsWasm() && !spec.Embedded {
		if spec.GOOS == "darwin" {
			extraLibs = append(extraLibs, "-Wl,-S")
		} else {
			extraLibs = append(extraLibs, "-Wl,-s")
		}
	}
	var execWrapper []string
	if cf.execFlag != "" {
		execWrapper, err = splitQuotedFlags(cf.execFlag)
		if err != nil {
			fatal(fmt.Errorf("invalid -exec flag: %w", err))
		}
	}
	var runTimeout time.Duration
	if cf.timeoutFlag != "" {
		runTimeout, _ = time.ParseDuration(cf.timeoutFlag)
	}

	rtPath := findRuntimeC()
	if sub == "test" {
		runTestSubcmd(cf, spec, be, opt, debugInfo, pgoProfile, sanitizer, overlayMap, rtPath, extraLibs, execWrapper, trace)
		return
	}

	baseModOpts := moduleCmdOpts{
		spec:             spec,
		be:               be,
		opt:              opt,
		enableLTO:        cf.lto.Enabled(),
		pgoProfile:       pgoProfile,
		pgoGenDir:        cf.pgoGenFlag,
		sanitizer:        sanitizer,
		debugInfo:        debugInfo,
		floatToUint32Sat: cf.gcSpec.FloatToUint32Sat,
		stringOverrides:  cf.ldSpec.StringOverrides,
		fieldTrackSym:    cf.ldSpec.FieldTrackSym,
		rtPath:           rtPath,
		extraLibs:        extraLibs,
		overlay:          overlayMap,
		modFile:          cf.modFileFlag,
		modMode:          cf.modFlag,
		buildMode:        cf.buildModeFlag,
		forceRebuild:     cf.forceRebuild,
		verbosePkgs:      cf.vPkgFlag,
		compilerVerbose:  cf.compilerVerbose,
		traceX:           cf.xTraceFlag,
		sizeFlag:         cf.sizeFlag,
		sizeFormat:       cf.sizeFormat,
		sizeLevel:        cf.sizeLevel,
		execCmd:          execWrapper,
		runTimeout:       runTimeout,
		stripGOFLAGS:     cf.hasGOFLAGS,
		emulatorFlag:      cf.emulatorFlag,
		portFlag:          cf.portFlag,
		debugArtifactMode: cf.debugArtifact,
		pclntabMode:       cf.pclntabMode,
		pclntabLoad:       cf.pclntabLoad,
		trace:             trace,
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

	if sub == "cmptest" {
		cmdOpts := baseModOpts
		cmdOpts.sub = "cmptest"
		if st, err := os.Stat(srcArg); err == nil && st.IsDir() {
			cmdOpts.dir = srcArg
			if len(cf.pkgArgs) > 1 {
				cmdOpts.progArgs = cf.pkgArgs[1:]
			}
		} else if strings.HasSuffix(srcArg, ".go") {
			i := 0
			for i < len(cf.pkgArgs) && strings.HasSuffix(cf.pkgArgs[i], ".go") {
				cmdOpts.goFiles = append(cmdOpts.goFiles, cf.pkgArgs[i])
				i++
			}
			cmdOpts.dir = filepath.Dir(cmdOpts.goFiles[0])
			if i < len(cf.pkgArgs) {
				cmdOpts.progArgs = cf.pkgArgs[i:]
			}
		} else {
			cmdOpts.dir = srcArg
		}
		runCmpTestCmd(cmdOpts, cf.genExpect)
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
				pkgOut := cf.outPath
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
				cmdOpts.oBin = cf.oBin.Resolve(pkgOut, ".bin")
				cmdOpts.oHex = cf.oHex.Resolve(pkgOut, ".hex")
				cmdOpts.oUF2 = cf.oUF2.Resolve(pkgOut, ".uf2")
				cmdOpts.oImg = cf.oImg.Resolve(pkgOut, ".img")
				cmdOpts.oZip = cf.oZip.Resolve(pkgOut, ".zip")
				runModuleCmd(cmdOpts)
			}
			return
		}
		if st, err := os.Stat(srcArg); err == nil && st.IsDir() {
			var extraArgs []string
			if len(cf.pkgArgs) > 1 {
				extraArgs = cf.pkgArgs[1:]
			}
			targetOut := cf.outPath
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
			cmdOpts.oBin = cf.oBin.Resolve(targetOut, ".bin")
			cmdOpts.oHex = cf.oHex.Resolve(targetOut, ".hex")
			cmdOpts.oUF2 = cf.oUF2.Resolve(targetOut, ".uf2")
			cmdOpts.oImg = cf.oImg.Resolve(targetOut, ".img")
			cmdOpts.oZip = cf.oZip.Resolve(targetOut, ".zip")
			cmdOpts.progArgs = extraArgs
			runModuleCmd(cmdOpts)
			return
		}
		if strings.HasSuffix(srcArg, ".go") {
			var goFiles []string
			var progArgs []string
			i := 0
			for i < len(cf.pkgArgs) && strings.HasSuffix(cf.pkgArgs[i], ".go") {
				goFiles = append(goFiles, cf.pkgArgs[i])
				i++
			}
			if i < len(cf.pkgArgs) {
				progArgs = cf.pkgArgs[i:]
			}
			dir := filepath.Dir(goFiles[0])
			cmdOpts := baseModOpts
			cmdOpts.sub = sub
			cmdOpts.dir = dir
			cmdOpts.goFiles = goFiles
			cmdOpts.outPath = cf.outPath
			cmdOpts.oBin = cf.oBin.Resolve(cf.outPath, ".bin")
			cmdOpts.oHex = cf.oHex.Resolve(cf.outPath, ".hex")
			cmdOpts.oUF2 = cf.oUF2.Resolve(cf.outPath, ".uf2")
			cmdOpts.oImg = cf.oImg.Resolve(cf.outPath, ".img")
			cmdOpts.oZip = cf.oZip.Resolve(cf.outPath, ".zip")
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
		GoVersion: cf.goVer,
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: srcArg, Src: string(srcBytes)}},
		Backend:   be,
		GOROOT:    resolveGOROOT(),
		RuntimeC:  rtPath,
		ExtraLibs: extraLibs,
		Opts: backend.Options{
			OptLevel:         opt,
			EmitIR:           sub == "ir",
			EmitObject:       sub != "ir",
			FunctionSections: sub == "obj" && (opt == backend.OptOz || opt == backend.OptOs),
			DebugInfo:        debugInfo,
			FloatToUint32Sat: cf.gcSpec.FloatToUint32Sat,
			PGOProfile:       pgoProfile,
			PGOGenDir:        cf.pgoGenFlag,
			Sanitizer:        sanitizer,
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
		out := cf.outPath
		if out == "" {
			out = "a.o"
		}
		if err := os.WriteFile(out, res.Object, 0o644); err != nil {
			fatal(err)
		}
	case "build":
		out := cf.outPath
		if out == "" {
			out = "a.out"
		}
		req.OutputPath = out
		if _, err := driver.BuildExecutable(req); err != nil {
			fatal(err)
		}
		if cf.sizeFlag {
			if err := emitSizeReport(out, cf.sizeFormat, cf.sizeLevel); err != nil {
				fatal(err)
			}
		}
	case "run":
		tmp, err := os.MkdirTemp("", "llgo2-run-*")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		bin := filepath.Join(tmp, "prog"+targetExeSuffix(spec))
		req.OutputPath = bin
		if _, err := driver.BuildExecutable(req); err != nil {
			fatal(err)
		}
		var progArgs []string
		if len(cf.pkgArgs) > 1 {
			progArgs = cf.pkgArgs[1:]
		}
		runChildExec(exec.Command(bin, progArgs...), execWrapper, bin, progArgs, runTimeout, cf.hasGOFLAGS)
	default:
		usage()
		os.Exit(2)
	}
}

func runToolCmd(args []string) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Println("compile")
		fmt.Println("symbolize")
		return
	}
	switch args[0] {
	case "compile":
		runToolCompile(args[1:])
	case "symbolize":
		runToolSymbolize(args[1:])
	default:
		runGoPassthrough("tool", args)
	}
}

func runTestSubcmd(
	cf *cliBuildFlags,
	spec *target.Spec,
	be backend.Backend,
	opt backend.OptLevel,
	debugInfo bool,
	pgoProfile string,
	sanitizer string,
	overlayMap map[string]string,
	rtPath string,
	extraLibs []string,
	execWrapper []string,
	trace *buildTrace,
) {
	cacheDir := resolveCacheDir()
	wd, _ := os.Getwd()
	patterns := cf.pkgArgs
	if len(patterns) == 0 {
		patterns = []string{"."}
	}
	var expanded []string
	for _, p := range patterns {
		dirs, perr := expandPackagePattern(wd, p, true)
		if perr != nil {
			fatal(perr)
		}
		expanded = append(expanded, dirs...)
	}
	if cf.testVet != "" && cf.testVet != "off" {
		if realGo, gerr := findRealGoTool(); gerr == nil && realGo != "" {
			vetArgs := []string{"vet"}
			if cf.testVet != "all" {
				for _, chk := range strings.Split(cf.testVet, ",") {
					chk = strings.TrimSpace(chk)
					if chk != "" {
						vetArgs = append(vetArgs, "-"+chk)
					}
				}
			}
			vetArgs = append(vetArgs, patterns...)
			vcmd := exec.Command(realGo, vetArgs...)
			vcmd.Stdout = os.Stdout
			vcmd.Stderr = os.Stderr
			if verr := vcmd.Run(); verr != nil {
				fatal(fmt.Errorf("go vet failed: %w", verr))
			}
		}
	}
	if len(expanded) > 1 && (cf.testCPUProfile != "" || cf.testMemProfile != "" || cf.testBlockProfile != "" || cf.testMutexProfile != "" || cf.testTrace != "") {
		fatal(fmt.Errorf("cannot use profile/trace output flags with multiple packages"))
	}

	var testArgs []string
	if cf.testJSON {
		testArgs = append(testArgs, "-test.v=test2json")
	} else if cf.vPkgFlag {
		testArgs = append(testArgs, "-test.v")
	}
	if cf.testShort {
		testArgs = append(testArgs, "-test.short")
	}
	if cf.testRun != "" {
		testArgs = append(testArgs, "-test.run="+cf.testRun)
	}
	if cf.testSkip != "" {
		testArgs = append(testArgs, "-test.skip="+cf.testSkip)
	}
	if cf.testList != "" {
		testArgs = append(testArgs, "-test.list="+cf.testList)
	}
	if cf.testCountSet && cf.testCount >= 0 {
		testArgs = append(testArgs, fmt.Sprintf("-test.count=%d", cf.testCount))
	} else {
		testArgs = append(testArgs, "-test.count=1")
	}
	if cf.testParallel > 0 {
		testArgs = append(testArgs, fmt.Sprintf("-test.parallel=%d", cf.testParallel))
	}
	if cf.testBench != "" {
		testArgs = append(testArgs, "-test.bench="+cf.testBench)
	}
	if cf.testBenchTime != "" {
		testArgs = append(testArgs, "-test.benchtime="+cf.testBenchTime)
	}
	if cf.testBenchMem {
		testArgs = append(testArgs, "-test.benchmem")
	}
	if cf.testFailFast {
		testArgs = append(testArgs, "-test.failfast")
	}
	if cf.testShuffle != "" {
		testArgs = append(testArgs, "-test.shuffle="+cf.testShuffle)
	}
	if cf.testFullPath {
		testArgs = append(testArgs, "-test.fullpath")
	}
	if cf.timeoutFlag != "" {
		testArgs = append(testArgs, "-test.timeout="+cf.timeoutFlag)
	}
	if cf.testOutputDir != "" {
		absDir, _ := filepath.Abs(cf.testOutputDir)
		_ = os.MkdirAll(absDir, 0o755)
		testArgs = append(testArgs, "-test.outputdir="+absDir)
	}
	if cf.testCoverProfile != "" {
		testArgs = append(testArgs, "-test.coverprofile="+cf.testCoverProfile)
	}
	if cf.testCPUProfile != "" {
		testArgs = append(testArgs, "-test.cpuprofile="+cf.testCPUProfile)
	}
	if cf.testMemProfile != "" {
		testArgs = append(testArgs, "-test.memprofile="+cf.testMemProfile)
	}
	if cf.testMemRateSet {
		testArgs = append(testArgs, fmt.Sprintf("-test.memprofilerate=%d", cf.testMemProfileRate))
	}
	if cf.testCPU != "" {
		testArgs = append(testArgs, "-test.cpu="+cf.testCPU)
	}
	if cf.testBlockProfile != "" {
		testArgs = append(testArgs, "-test.blockprofile="+cf.testBlockProfile)
	}
	if cf.testBlockRateSet {
		testArgs = append(testArgs, fmt.Sprintf("-test.blockprofilerate=%d", cf.testBlockProfileRate))
	}
	if cf.testMutexProfile != "" {
		testArgs = append(testArgs, "-test.mutexprofile="+cf.testMutexProfile)
	}
	if cf.testMutexFracSet {
		testArgs = append(testArgs, fmt.Sprintf("-test.mutexprofilefraction=%d", cf.testMutexProfileFraction))
	}
	if cf.testTrace != "" {
		testArgs = append(testArgs, "-test.trace="+cf.testTrace)
	}
	if cf.testFuzz != "" {
		testArgs = append(testArgs, "-test.fuzz="+cf.testFuzz)
		if cf.testFuzzCacheDir == "" {
			fuzzDir := filepath.Join(cacheDir, "fuzz")
			_ = os.MkdirAll(fuzzDir, 0o755)
			testArgs = append(testArgs, "-test.fuzzcachedir="+fuzzDir)
		}
	}
	if cf.testFuzzTime != "" {
		testArgs = append(testArgs, "-test.fuzztime="+cf.testFuzzTime)
	}
	if cf.testFuzzMinimizeTime != "" {
		testArgs = append(testArgs, "-test.fuzzminimizetime="+cf.testFuzzMinimizeTime)
	}
	if cf.testFuzzWorker {
		testArgs = append(testArgs, "-test.fuzzworker")
	}
	if cf.testFuzzCacheDir != "" {
		testArgs = append(testArgs, "-test.fuzzcachedir="+cf.testFuzzCacheDir)
	}
	if cf.testPanicOnExit0 {
		testArgs = append(testArgs, "-test.paniconexit0")
	}
	if cf.testLogFile != "" {
		testArgs = append(testArgs, "-test.testlogfile="+cf.testLogFile)
	}
	if cf.testGoCoverDir != "" {
		testArgs = append(testArgs, "-test.gocoverdir="+cf.testGoCoverDir)
	}
	if len(cf.testExtraArgs) > 0 {
		testArgs = append(testArgs, cf.testExtraArgs...)
	}

	keepBin := cf.testC || cf.outPath != "" || cf.testCPUProfile != "" || cf.testMemProfile != "" || cf.testBlockProfile != "" || cf.testMutexProfile != "" || cf.testTrace != "" || cf.testArtifacts
	goroot := resolveGOROOT()
	opts := backend.Options{
		OptLevel:         opt,
		EmitObject:       true,
		EnableLTO:        cf.lto.Enabled(),
		DebugInfo:        debugInfo,
		FloatToUint32Sat: cf.gcSpec.FloatToUint32Sat,
		PGOProfile:       pgoProfile,
		PGOGenDir:        cf.pgoGenFlag,
		Sanitizer:        sanitizer,
	}
	if len(expanded) == 1 {
		pkgDir := expanded[0]
		if cf.xTraceFlag {
			fmt.Fprintf(os.Stderr, "llgo2 test %s\n", pkgDir)
		}
		endSpan := trace.span("test:"+filepath.Base(pkgDir), "test", map[string]string{"dir": pkgDir})
		res, err := driver.TestModule(driver.TestModuleRequest{
			PkgDir:          pkgDir,
			GOROOT:          goroot,
			Target:          spec,
			Backend:         be,
			Opts:            opts,
			CacheDir:        cacheDir,
			Overlay:         overlayMap,
			ModFile:         cf.modFileFlag,
			ModMode:         cf.modFlag,
			BuildMode:       cf.buildModeFlag,
			ForceRebuild:    cf.forceRebuild,
			VerbosePkgs:     cf.vPkgFlag,
			RuntimeC:        rtPath,
			ExtraLibs:       extraLibs,
			Args:            testArgs,
			ExecCmd:         execWrapper,
			CompileOnly:     cf.testC,
			KeepBinary:      keepBin,
			OutputPath:      cf.outPath,
			StringOverrides: cf.ldSpec.StringOverrides,
			FieldTrackSym:   cf.ldSpec.FieldTrackSym,
			StripEnvGOFLAGS: cf.hasGOFLAGS,
		})
		endSpan()
		if err != nil {
			fatal(err)
		}
		if cf.testJSON && !cf.testC {
			if err := emitTest2JSON(filepath.Base(pkgDir), res.Output); err != nil {
				fmt.Print(res.Output)
			}
		} else {
			fmt.Print(res.Output)
		}
		if res.ExitCode != 0 {
			os.Exit(res.ExitCode)
		}
		return
	}

	// Multi-package `llgo2 test`: unified Go-style compile+run DAG with a shared
	// BuildSession (export/HIR/reach caches, singleflight object dedup, shared
	// stdlib cache, and bounded -p concurrency across compile, link, and runs).
	perPkgTimeout := 10*time.Minute + 30*time.Second
	if cf.timeoutFlag != "" {
		if d, perr := time.ParseDuration(cf.timeoutFlag); perr == nil && d > 0 {
			perPkgTimeout = d + 30*time.Second
		}
	}
	reqs := make([]driver.TestModuleRequest, len(expanded))
	labels := make([]string, len(expanded))
	for i, pkgDir := range expanded {
		rel := pkgDir
		if r, rerr := filepath.Rel(wd, pkgDir); rerr == nil && !strings.HasPrefix(r, "..") {
			if r == "." {
				rel = "."
			} else {
				rel = "./" + filepath.ToSlash(r)
			}
		}
		labels[i] = rel
		if cf.xTraceFlag {
			fmt.Fprintf(os.Stderr, "llgo2 test %s\n", rel)
		}
		reqs[i] = driver.TestModuleRequest{
			PkgDir:          pkgDir,
			GOROOT:          goroot,
			Target:          spec,
			Backend:         be,
			Opts:            opts,
			CacheDir:        cacheDir,
			Overlay:         overlayMap,
			ModFile:         cf.modFileFlag,
			ModMode:         cf.modFlag,
			BuildMode:       cf.buildModeFlag,
			ForceRebuild:    cf.forceRebuild,
			VerbosePkgs:     cf.vPkgFlag,
			RuntimeC:        rtPath,
			ExtraLibs:       extraLibs,
			Args:            testArgs,
			ExecCmd:         execWrapper,
			CompileOnly:     cf.testC,
			KeepBinary:      keepBin,
			OutputPath:      cf.outPath,
			StringOverrides: cf.ldSpec.StringOverrides,
			FieldTrackSym:   cf.ldSpec.FieldTrackSym,
			StripEnvGOFLAGS: cf.hasGOFLAGS,
		}
	}
	sharedStd := !cf.lto.Enabled() && !debugInfo && sanitizer == "" && (spec == nil || (!spec.Embedded && (!spec.IsWasm() || spec.WasmProvider == "wasi")))
	overallExit := 0
	endSpan := trace.span("test:batch", "test", map[string]string{"pkgs": fmt.Sprintf("%d", len(reqs))})
	_, batchErr := driver.RunTestBatch(context.Background(), reqs, driver.TestBatchOptions{
		Workers:           cf.pJobsFlag,
		FailFast:          cf.testFailFast,
		SharedStdlibCache: sharedStd,
		PerPkgTimeout:     perPkgTimeout,
		OnResult: func(i int, res *driver.TestResult) {
			label := labels[i]
			if res.BuildErr != nil {
				fmt.Fprintf(os.Stdout, "# %s\n%v\nFAIL\t%s [build failed]\n", label, res.BuildErr, label)
				if overallExit == 0 {
					overallExit = 1
				}
				return
			}
			if cf.testC {
				return
			}
			if cf.testJSON {
				if err := emitTest2JSON(label, res.Output); err != nil {
					fmt.Print(res.Output)
				}
			} else if res.ExitCode != 0 {
				fmt.Print(res.Output)
				if res.Output != "" && !strings.HasSuffix(res.Output, "\n") {
					fmt.Println()
				}
				fmt.Fprintf(os.Stdout, "FAIL\t%s\t%.3fs\n", label, res.Duration.Seconds())
			} else if cf.vPkgFlag {
				fmt.Print(res.Output)
				if res.Output != "" && !strings.HasSuffix(res.Output, "\n") {
					fmt.Println()
				}
				fmt.Fprintf(os.Stdout, "ok  \t%s\t%.3fs\n", label, res.Duration.Seconds())
			} else {
				fmt.Fprintf(os.Stdout, "ok  \t%s\t%.3fs\n", label, res.Duration.Seconds())
			}
			if res.ExitCode != 0 && overallExit == 0 {
				overallExit = res.ExitCode
			}
		},
	})
	endSpan()
	if batchErr != nil {
		fatal(batchErr)
	}
	if overallExit != 0 {
		os.Exit(overallExit)
	}
}

func emitTest2JSON(pkgName, output string) error {
	goBin, err := findRealGoTool()
	if err != nil {
		return err
	}
	cmd := exec.Command(goBin, "tool", "test2json", "-t", "-p", pkgName)
	cmd.Env = passthroughEnv()
	cmd.Stdin = bytes.NewBufferString(output)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runChildExec(baseCmd *exec.Cmd, execWrapper []string, binPath string, progArgs []string, timeout time.Duration, stripGOFLAGS bool) {
	var ctx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), timeout)
		defer cancel()
	} else {
		ctx = context.Background()
	}
	var cmd *exec.Cmd
	if len(execWrapper) > 0 {
		args := make([]string, 0, len(execWrapper)+len(progArgs))
		args = append(args, execWrapper[1:]...)
		args = append(args, binPath)
		args = append(args, progArgs...)
		cmd = exec.CommandContext(ctx, execWrapper[0], args...)
	} else {
		cmd = exec.CommandContext(ctx, baseCmd.Path, baseCmd.Args[1:]...)
	}
	if stripGOFLAGS {
		cmd.Env = filterOutCLIEnv(os.Environ(), "GOFLAGS")
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			fatal(fmt.Errorf("command timed out after %s", timeout))
		}
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fatal(err)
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
	var candidates []string
	if root := resolveLLGO2RootDir(); root != "" {
		candidates = append(candidates, filepath.Join(root, "runtime", "c", "llgo2_rt.c"))
	}
	candidates = append(candidates,
		"runtime/c/llgo2_rt.c",
		"../runtime/c/llgo2_rt.c",
	)
	if exe, err := os.Executable(); err == nil && exe != "" {
		exePaths := []string{exe}
		if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil && realExe != "" && realExe != exe {
			exePaths = append(exePaths, realExe)
		}
		for _, ep := range exePaths {
			dir := filepath.Dir(ep)
			candidates = append(candidates,
				filepath.Join(dir, "runtime", "c", "llgo2_rt.c"),
				filepath.Join(filepath.Dir(dir), "runtime", "c", "llgo2_rt.c"),
			)
		}
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

var (
	detectedGOROOTOnce sync.Once
	detectedGOROOT     string
)

func isValidGOROOT(dir string) bool {
	if dir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(dir, "src", "runtime"))
	return err == nil && st.IsDir()
}

func resolveGOROOT() string {
	if g := strings.TrimSpace(os.Getenv("GOROOT")); g != "" {
		return g
	}
	if g := runtime.GOROOT(); isValidGOROOT(g) {
		return g
	}
	// Prebuilt release binaries carry the build runner's runtime.GOROOT();
	// discover the host Go toolchain's GOROOT from PATH when that path is absent.
	detectedGOROOTOnce.Do(func() {
		if goBin, err := findRealGoOnPath(); err == nil && goBin != "" {
			cmd := exec.Command(goBin, "env", "GOROOT")
			cmd.Env = passthroughEnv()
			if out, err := cmd.Output(); err == nil {
				if cand := strings.TrimSpace(string(out)); isValidGOROOT(cand) {
					detectedGOROOT = cand
				}
			}
		}
	})
	if detectedGOROOT != "" {
		return detectedGOROOT
	}
	return runtime.GOROOT()
}

func resolveCacheDir() string {
	if c := os.Getenv("LLGO2_CACHE"); c != "" {
		return c
	}
	if c := os.Getenv("LLGO_BUILD_CACHE"); c != "" {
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
	oUF2, oImg, oZip string
	spec             *target.Spec
	be               backend.Backend
	opt              backend.OptLevel
	enableLTO        bool
	pgoProfile       string
	pgoGenDir        string
	sanitizer        string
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
	compilerVerbose  bool
	traceX           bool
	sizeFlag         bool
	sizeFormat       string
	sizeLevel        string
	execCmd          []string
	runTimeout       time.Duration
	stripGOFLAGS     bool
	emulatorFlag      bool
	portFlag          string
	debugArtifactMode string
	pclntabMode       string
	pclntabLoad       string
	trace             *buildTrace
}

func runModuleCmd(o moduleCmdOpts) {
	if o.traceX {
		fmt.Fprintf(os.Stderr, "llgo2 %s -O%d -buildmode=%s %s\n", o.sub, o.opt, o.buildMode, o.dir)
	}
	cacheDir := resolveCacheDir()
	var binPath string
	hasExtraFW := o.oBin != "" || o.oHex != "" || o.oUF2 != "" || o.oImg != "" || o.oZip != ""
	var extraFWTmp string
	if o.sub == "run" || o.sub == "flash" {
		tmp, err := os.MkdirTemp("", "llgo2-modrun-*")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		binPath = filepath.Join(tmp, "prog"+targetExeSuffix(o.spec))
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
		outExt := strings.ToLower(filepath.Ext(o.outPath))
		isFWExt := outExt == ".bin" || outExt == ".hex" || outExt == ".uf2" || outExt == ".img" || outExt == ".zip"
		if (o.outPath == "" || isFWExt) && hasExtraFW && o.spec != nil && o.spec.Embedded {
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
	endBuild := o.trace.span("build:"+o.dir, "build", map[string]string{"out": binPath})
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
			Sanitizer:        o.sanitizer,
			FunctionSections: o.opt == backend.OptOz || o.opt == backend.OptOs || o.spec.Embedded || o.spec.IsWasm(),
			DebugInfo:        o.debugInfo || o.debugArtifactMode == "external",
			FloatToUint32Sat: o.floatToUint32Sat,
		},
		CacheDir:          cacheDir,
		Overlay:           o.overlay,
		ModFile:           o.modFile,
		ModMode:           o.modMode,
		BuildMode:         o.buildMode,
		ForceRebuild:      o.forceRebuild,
		VerbosePkgs:       o.verbosePkgs,
		RuntimeC:          o.rtPath,
		ExtraLibs:         o.extraLibs,
		OutputPath:        binPath,
		StringOverrides:   o.stringOverrides,
		FieldTrackSym:     o.fieldTrackSym,
		DebugArtifactMode: o.debugArtifactMode,
		PclntabMode:       o.pclntabMode,
		PclntabLoad:       o.pclntabLoad,
	})
	endBuild()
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
		if o.oZip != "" {
			if err := firmware.ConvertELF(binPath, o.oZip, "zip", o.spec.UF2FamilyID); err != nil {
				fatal(err)
			}
		}
	}
	if o.sub == "build" && o.sizeFlag {
		if err := emitSizeReport(binPath, o.sizeFormat, o.sizeLevel); err != nil {
			fatal(err)
		}
	}
	if o.sub == "flash" || (o.sub == "run" && o.spec != nil && o.spec.Embedded && !o.emulatorFlag && (o.spec.FlashMethod != "" || o.spec.FlashCommand != "")) {
		if err := flash.Flash(flash.Options{
			Spec:    o.spec,
			ELFPath: binPath,
			Port:    o.portFlag,
			Verbose: o.verbosePkgs || o.traceX,
		}); err != nil {
			fatal(err)
		}
		return
	}
	if o.sub == "run" {
		endRun := o.trace.span("run:"+o.dir, "run", nil)
		runChildExec(execTargetCmd(o.spec, binPath, o.progArgs), o.execCmd, binPath, o.progArgs, o.runTimeout, o.stripGOFLAGS)
		endRun()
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
		if spec.Emulator != "" {
			if emuArgs, err := splitQuotedFlags(strings.ReplaceAll(spec.Emulator, "{}", binPath)); err == nil && len(emuArgs) > 0 {
				return exec.Command(emuArgs[0], emuArgs[1:]...)
			}
		}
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
  build      compile packages and dependencies (-o, -C, -O0..-Oz, -lto, -size, -debug-trace, -target, -buildmode)
  run        compile and run Go program (or flash embedded board unless -emulator)
  flash      compile and flash embedded firmware to target board (-target, -port)
  monitor    attach to serial port and symbolize device panic addresses (-port, -baudrate)
  debug      build with DWARF and launch debugger session (-backend auto|lldb|gdb|wasmtime|browser, -remote, -server, -load)
  gdb        launch GNU GDB 12+ with LLGo2 pretty-printer plugin (-gdb)
  lldb       launch LLDB 18+ / Apple LLDB with LLGo2 pretty-printer plugin (-lldb)
  cmptest    compile & run with llgo2 and compare against llgo.expect or go (-gen)
  install    compile and install packages to GOBIN
  test       compile and run tests (-v, -json, -run, -skip, -list, -bench, -count, -failfast, -shuffle, -cpuprofile, -memprofile, -args)
  ir         emit LLVM IR for single-file package
  obj        emit object file for single-file package
  clean      remove object files and cached build artifacts (-C, -cache, -testcache, -modcache)
  env        print Go and LLGo2 environment information (-json, -changed, -w, -u, -target)
  version    print LLGo2 version (-C, -m, -v, -json)
  bug        start an LLGo2 bug report (-n)
  tool       run specified toolchain tool (compile, symbolize, ...)
  fmt, doc, mod, work, fix, generate, get, list, vet
             delegated cleanly to Go toolchain with recursion guard and -target support`)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "llgo2:", err)
	os.Exit(1)
}
