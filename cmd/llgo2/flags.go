package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/driver"
)

// ltoFlagValue supports both `-lto` (boolean true => thin) and `-lto=off|thin|full`.
type ltoFlagValue struct {
	mode string
}

func (l *ltoFlagValue) String() string {
	if l.mode == "" {
		return "off"
	}
	return l.mode
}

func (l *ltoFlagValue) IsBoolFlag() bool { return true }

func (l *ltoFlagValue) Set(v string) error {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "true", "1", "thin":
		l.mode = "thin"
	case "false", "0", "off":
		l.mode = "off"
	case "full":
		l.mode = "full"
	default:
		return fmt.Errorf("invalid -lto value %q (expected off, thin, or full)", v)
	}
	return nil
}

func (l *ltoFlagValue) Enabled() bool { return l.mode == "thin" || l.mode == "full" }

// boolOrPathFlag supports both LLGo boolean form (`-obin`) and LLGo2 path form (`-obin=out.bin`).
type boolOrPathFlag struct {
	enabled bool
	path    string
}

func (b *boolOrPathFlag) String() string {
	if b.path != "" {
		return b.path
	}
	if b.enabled {
		return "true"
	}
	return ""
}

func (b *boolOrPathFlag) IsBoolFlag() bool { return true }

func (b *boolOrPathFlag) Set(v string) error {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "true", "1":
		b.enabled = true
	case "false", "0":
		b.enabled = false
		b.path = ""
	default:
		b.enabled = true
		b.path = v
	}
	return nil
}

func (b *boolOrPathFlag) Resolve(baseOut, ext string) string {
	if !b.enabled {
		return ""
	}
	if b.path != "" {
		return b.path
	}
	base := baseOut
	if base == "" {
		base = "a.out"
	}
	if e := filepath.Ext(base); e != "" {
		base = strings.TrimSuffix(base, e)
	}
	return base + ext
}

// unsupportedFlagValue rejects a flag immediately during flag parsing.
type unsupportedFlagValue struct {
	name   string
	isBool bool
}

func (u *unsupportedFlagValue) String() string   { return "" }
func (u *unsupportedFlagValue) IsBoolFlag() bool { return u.isBool }
func (u *unsupportedFlagValue) Set(v string) error {
	if u.isBool && (v == "false" || v == "0") {
		return nil
	}
	return fmt.Errorf("%s is not supported by llgo2", u.name)
}

type cliBuildFlags struct {
	sub string

	// Outputs
	outPath string
	oBin    boolOrPathFlag
	oHex    boolOrPathFlag
	oUF2    boolOrPathFlag
	oImg    boolOrPathFlag
	oZip    boolOrPathFlag

	// Opt / Codegen / Toolchain
	goVer           string
	optFlag         string
	optExplicit     string // tracks -O0..-Oz or -O=<v> for mutual exclusion
	lto             ltoFlagValue
	ltoPassPlugin   string
	pgoFlag         string
	pgoGenFlag      string
	raceFlag        bool
	asanFlag        bool
	debugFlag       bool
	namedTarget     string
	backendFlag     string
	tagsFlag        string
	gcFlagsFlag     string
	ldFlagsFlag     string
	asmFlagsFlag    string
	modFlag         string
	modFileFlag     string
	modCacheRWFlag  bool
	overlayFlag     string
	buildModeFlag   string
	forceRebuild    bool
	dryRunFlag      bool
	xTraceFlag      bool
	vPkgFlag        bool
	compilerVerbose bool
	workKeepFlag    bool
	pJobsFlag       int
	trimpathFlag    bool

	// LLGo parity build/runtime controls
	sizeFlag       bool
	sizeFormat     string
	sizeLevel      string
	debugTrace     string
	coverFlag      bool
	coverMode      string
	coverPkg       string
	pclntabMode    string
	pclntabLoad    string
	wasmStrip      string
	debugArtifact  string
	goroutineStack string

	// Run / Embedded / CmpTest controls
	execFlag     string
	timeoutFlag  string
	emulatorFlag bool
	portFlag     string
	baudrateFlag int
	genExpect    bool

	// Test-specific flags
	testC                    bool
	testShort                bool
	testRun                  string
	testSkip                 string
	testList                 string
	testCount                int
	testCountSet             bool
	testParallel             int
	testBench                string
	testBenchTime            string
	testBenchMem             bool
	testFailFast             bool
	testJSON                 bool
	testShuffle              string
	testFullPath             bool
	testCoverProfile         string
	testCPUProfile           string
	testMemProfile           string
	testMemProfileRate       int
	testMemRateSet           bool
	testCPU                  string
	testBlockProfile         string
	testBlockProfileRate     int
	testBlockRateSet         bool
	testMutexProfile         string
	testMutexProfileFraction int
	testMutexFracSet         bool
	testTrace                string
	testFuzz                 string
	testFuzzTime             string
	testFuzzMinimizeTime     string
	testFuzzWorker           bool
	testFuzzCacheDir         string
	testVet                  string
	testOutputDir            string
	testArtifacts            bool
	testPanicOnExit0         bool
	testLogFile              string
	testGoCoverDir           string

	// Parsed positional & passthrough args
	pkgArgs       []string
	progArgs      []string
	testExtraArgs []string
	gcSpec        driver.GCFlagsSpec
	ldSpec        driver.LDFlagsSpec
	hasGOFLAGS    bool
}

var unsupportedBuildFlags = map[string]bool{
	"-msan":          true,
	"-linkshared":    true,
	"-compiler":      false,
	"-gccgoflags":    false,
	"-installsuffix": false,
	"-pkgdir":        false,
	"-toolexec":      false,
}

var unsupportedTestFlags = map[string]bool{}

var testOnlyFlagNames = map[string]bool{
	"c": true, "short": true, "run": true, "skip": true, "list": true,
	"count": true, "parallel": true, "bench": true, "benchtime": true,
	"benchmem": true, "failfast": true, "json": true, "shuffle": true,
	"fullpath": true, "coverprofile": true, "cpuprofile": true,
	"memprofile": true, "memprofilerate": true, "outputdir": true,
	"artifacts": true, "paniconexit0": true, "testlogfile": true,
	"gocoverdir": true, "timeout": true, "args": true,
	"cpu": true, "blockprofile": true, "blockprofilerate": true,
	"mutexprofile": true, "mutexprofilefraction": true, "trace": true,
	"fuzz": true, "fuzztime": true, "fuzzminimizetime": true,
	"fuzzworker": true, "fuzzcachedir": true, "vet": true,
}

func isTestOnlyFlag(tok string) (isTest bool, takesArg bool) {
	if !strings.HasPrefix(tok, "-") {
		return false, false
	}
	name := strings.TrimLeft(tok, "-")
	hasEq := false
	if eq := strings.IndexByte(name, '='); eq >= 0 {
		name = name[:eq]
		hasEq = true
	}
	base := strings.TrimPrefix(name, "test.")
	if !testOnlyFlagNames[base] {
		return false, false
	}
	isBool := base == "c" || base == "short" || base == "benchmem" ||
		base == "failfast" || base == "json" || base == "fullpath" ||
		base == "artifacts" || base == "paniconexit0" || base == "args" ||
		base == "fuzzworker"
	return true, !hasEq && !isBool
}

// filterGOFLAGSForSub filters out test-only flags when running non-test
// commands (matching Go's GOFLAGS rules) and rejects -C inside GOFLAGS.
func filterGOFLAGSForSub(sub string, gf []string) ([]string, error) {
	out := make([]string, 0, len(gf))
	for i := 0; i < len(gf); i++ {
		tok := gf[i]
		name := strings.TrimLeft(tok, "-")
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		if name == "C" {
			return nil, fmt.Errorf("cannot use -C flag in GOFLAGS")
		}
		if sub != "test" && sub != "run" {
			if isT, takesVal := isTestOnlyFlag(tok); isT {
				if takesVal && i+1 < len(gf) {
					i++
				}
				continue
			}
		}
		out = append(out, tok)
	}
	return out, nil
}

// normalizeTestArgs splits `llgo2 test` arguments on `-args`, hoists interspersed
// known flags appearing after package patterns, and validates rejected `-test.*` flags.
func normalizeTestArgs(raw []string) (flagArgs []string, pkgArgs []string, afterArgs []string, err error) {
	// First split at `-args` (or `--`).
	splitAt := -1
	for i, a := range raw {
		if a == "-args" || a == "--args" {
			splitAt = i
			break
		}
	}
	mainArgs := raw
	if splitAt >= 0 {
		mainArgs = raw[:splitAt]
		afterArgs = raw[splitAt+1:]
		for _, a := range afterArgs {
			if !strings.HasPrefix(a, "-") {
				continue
			}
			n := "-" + strings.TrimPrefix(strings.TrimLeft(a, "-"), "test.")
			if eq := strings.IndexByte(n, '='); eq >= 0 {
				n = n[:eq]
			}
			if _, bad := unsupportedTestFlags[n]; bad {
				return nil, nil, nil, fmt.Errorf("%s is not supported by llgo2", a)
			}
		}
	}

	// Scan mainArgs so flags placed after package patterns (e.g. `llgo2 test ./pkg -v -run=Foo`)
	// are still parsed as test flags, matching `go test`.
	boolFlags := map[string]bool{
		"a": true, "n": true, "x": true, "v": true, "work": true, "g": true,
		"c": true, "short": true, "benchmem": true, "failfast": true, "json": true,
		"fullpath": true, "artifacts": true, "paniconexit0": true, "cover": true,
		"trimpath": true, "modcacherw": true, "emulator": true, "size": true,
		"compiler-verbose": true, "cv": true, "lto": true, "race": true,
		"msan": true, "asan": true, "linkshared": true, "fuzzworker": true,
		"O0": true, "O1": true, "O2": true, "O3": true, "Os": true, "Oz": true,
		"obin": true, "ohex": true, "ouf2": true, "oimg": true, "ozip": true,
		"h": true, "help": true,
	}
	for i := 0; i < len(mainArgs); i++ {
		a := mainArgs[i]
		if a == "--" {
			pkgArgs = append(pkgArgs, mainArgs[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pkgArgs = append(pkgArgs, a)
			continue
		}
		flagArgs = append(flagArgs, a)
		if strings.ContainsRune(a, '=') {
			continue
		}
		trimmed := strings.TrimLeft(a, "-")
		base := strings.TrimPrefix(trimmed, "test.")
		if boolFlags[trimmed] || boolFlags[base] {
			continue
		}
		if i+1 < len(mainArgs) {
			i++
			flagArgs = append(flagArgs, mainArgs[i])
		}
	}
	return flagArgs, pkgArgs, afterArgs, nil
}

func parseCLIBuildFlags(sub string, cliArgs []string) (*cliBuildFlags, error) {
	c := &cliBuildFlags{
		sub:                sub,
		goVer:              "go1.27",
		optFlag:            "0",
		pgoFlag:            "auto",
		backendFlag:        "auto",
		sizeFormat:         "text",
		sizeLevel:          "full",
		pclntabMode:        "embedded",
		pclntabLoad:        "lazy",
		wasmStrip:          "none",
		baudrateFlag:       115200,
		testCount:          1,
		testMemProfileRate: 1,
	}

	rawArgs := cliArgs
	if sub == "build" || sub == "run" || sub == "test" || sub == "install" || sub == "cmptest" {
		if rawGF := strings.TrimSpace(os.Getenv("GOFLAGS")); rawGF != "" {
			c.hasGOFLAGS = true
			gf, err := splitQuotedFlags(rawGF)
			if err != nil {
				return nil, err
			}
			gf, err = filterGOFLAGSForSub(sub, gf)
			if err != nil {
				return nil, err
			}
			rawArgs = append(gf, cliArgs...)
		}
	}

	var parseInput []string
	if sub == "test" {
		fArgs, pArgs, aArgs, err := normalizeTestArgs(rawArgs)
		if err != nil {
			return nil, err
		}
		parseInput = fArgs
		c.pkgArgs = pArgs
		c.testExtraArgs = aArgs
	} else {
		parseInput = rawArgs
	}

	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	setOptLevel := func(lvl string) error {
		if c.optExplicit != "" && c.optExplicit != lvl {
			return fmt.Errorf("conflicting optimization flags: -O%s and -O%s", c.optExplicit, lvl)
		}
		c.optExplicit = lvl
		c.optFlag = lvl
		return nil
	}
	for _, lvl := range []string{"0", "1", "2", "3", "s", "z"} {
		lvl := lvl
		fs.BoolFunc("O"+lvl, "set optimization level -O"+lvl, func(s string) error {
			if s == "false" || s == "0" {
				return nil
			}
			return setOptLevel(lvl)
		})
	}
	fs.Func("O", "optimization level: 0, 1, 2, 3, s, z", func(s string) error {
		switch s {
		case "0", "1", "2", "3", "s", "z":
			return setOptLevel(s)
		default:
			return fmt.Errorf("invalid -O value %q (expected 0, 1, 2, 3, s, or z)", s)
		}
	})

	fs.StringVar(&c.outPath, "o", "", "output executable path")
	fs.Var(&c.oBin, "obin", "emit embedded raw/ESP firmware .bin image")
	fs.Var(&c.oHex, "ohex", "emit embedded Intel HEX .hex firmware image")
	fs.Var(&c.oUF2, "ouf2", "emit embedded UF2 .uf2 firmware image")
	fs.Var(&c.oImg, "oimg", "emit embedded 4 MiB ESP flash .img image")
	fs.Var(&c.oZip, "ozip", "emit embedded Nordic DFU .zip firmware package")
	fs.StringVar(&c.goVer, "gover", "go1.27", "Go language version (go1.20-go1.28)")
	fs.Var(&c.lto, "lto", "enable ThinLTO/FullLTO: off, thin, full (or bare -lto for thin)")
	fs.StringVar(&c.ltoPassPlugin, "lto-pass-plugin", "", "LLVM LTO pass plugin path (requires -lto=full)")
	fs.StringVar(&c.pgoFlag, "pgo", "auto", "LLVM .profdata PGO profile: auto (default.pgo), off, or path")
	fs.StringVar(&c.pgoGenFlag, "pgo-gen", "", "directory for LLVM PGO instrumentation .profraw output")
	fs.BoolVar(&c.raceFlag, "race", false, "enable LLVM ThreadSanitizer (TSan) data race detection")
	fs.BoolVar(&c.asanFlag, "asan", false, "enable LLVM AddressSanitizer (ASan) memory safety checks")
	fs.BoolVar(&c.debugFlag, "g", false, "emit DWARF debug information")
	fs.StringVar(&c.namedTarget, "target", "", "named target profile or JSON file (e.g. wasi, esp32c3, cortex-m4)")
	fs.StringVar(&c.backendFlag, "backend", "auto", "codegen backend: auto, llvm, tier0, kova")
	fs.StringVar(&c.tagsFlag, "tags", "", "comma- or space-separated list of additional build tags")
	fs.StringVar(&c.gcFlagsFlag, "gcflags", "", "arguments to pass on each compiler invocation")
	fs.StringVar(&c.ldFlagsFlag, "ldflags", "", "arguments to pass on each linker invocation")
	fs.StringVar(&c.asmFlagsFlag, "asmflags", "", "accepted for go CLI compatibility")
	fs.StringVar(&c.modFlag, "mod", "", "module download mode: readonly, vendor, or mod")
	fs.StringVar(&c.modFileFlag, "modfile", "", "alternate go.mod file path")
	fs.BoolVar(&c.modCacheRWFlag, "modcacherw", false, "leave newly-created directories in module cache read-write")
	fs.StringVar(&c.overlayFlag, "overlay", "", "JSON file describing a build file overlay")
	fs.StringVar(&c.buildModeFlag, "buildmode", "", "build mode: default, exe, c-archive, c-shared")
	fs.BoolVar(&c.forceRebuild, "a", false, "force rebuilding of already up-to-date packages")
	fs.BoolVar(&c.dryRunFlag, "n", false, "print commands but do not run them")
	fs.BoolVar(&c.xTraceFlag, "x", false, "print build commands")
	fs.BoolVar(&c.vPkgFlag, "v", false, "print package names as they are compiled")
	fs.BoolVar(&c.compilerVerbose, "compiler-verbose", false, "print verbose internal compiler diagnostics")
	fs.BoolVar(&c.compilerVerbose, "cv", false, "shorthand for -compiler-verbose")
	fs.BoolVar(&c.workKeepFlag, "work", false, "print temporary work directory and do not delete it")
	fs.IntVar(&c.pJobsFlag, "p", 0, "number of programs/packages to build in parallel")
	fs.BoolVar(&c.trimpathFlag, "trimpath", false, "accepted for go CLI compatibility")

	// LLGo parity build/runtime controls
	fs.BoolVar(&c.sizeFlag, "size", false, "print output binary section size report")
	fs.StringVar(&c.sizeFormat, "size-format", "text", "size report format: text or json")
	fs.StringVar(&c.sizeLevel, "size-level", "full", "size report detail level: full, module, package")
	fs.StringVar(&c.debugTrace, "debug-trace", "", "write Chrome/Perfetto JSON build trace to path")
	fs.BoolVar(&c.coverFlag, "cover", false, "enable coverage analysis")
	fs.StringVar(&c.coverMode, "covermode", "", "coverage mode: set, count, atomic")
	fs.StringVar(&c.coverPkg, "coverpkg", "", "comma-separated package patterns for coverage")
	fs.StringVar(&c.pclntabMode, "pclntab", "embedded", "pclntab mode: embedded, external, none")
	fs.StringVar(&c.pclntabLoad, "pclntab-load", "lazy", "Wasm external pclntab load policy: lazy, required, background, none")
	fs.StringVar(&c.wasmStrip, "wasm-strip", "none", "Wasm strip level: none, debug, all")
	fs.StringVar(&c.debugArtifact, "debug-artifact", "", "debug artifact policy: embedded, external, host, none")
	fs.StringVar(&c.goroutineStack, "goroutine-stack-size", "", "default goroutine/thread stack size (e.g. 2MB)")
	fs.StringVar(&c.goroutineStack, "pthread-stack-size", "", "alias for -goroutine-stack-size")

	// Run / Embedded / CmpTest flags
	fs.StringVar(&c.execFlag, "exec", "", "invoke binary using xprog")
	fs.StringVar(&c.timeoutFlag, "timeout", "", "execution timeout duration")
	fs.BoolVar(&c.emulatorFlag, "emulator", false, "run embedded target in configured emulator")
	fs.StringVar(&c.portFlag, "port", "", "serial port for flashing or monitoring")
	fs.IntVar(&c.baudrateFlag, "baudrate", 115200, "serial port baud rate")
	if sub == "cmptest" {
		fs.BoolVar(&c.genExpect, "gen", false, "generate llgo.expect file")
	}

	// Unsupported build flags registered for clear early rejection.
	for name, isBool := range unsupportedBuildFlags {
		fs.Var(&unsupportedFlagValue{name: name, isBool: isBool}, strings.TrimPrefix(name, "-"), "unsupported")
	}

	// Test flags + `-test.*` aliases.
	if sub == "test" {
		bindBool := func(dst *bool, name, usage string) {
			fs.BoolVar(dst, name, *dst, usage)
			fs.BoolVar(dst, "test."+name, *dst, usage)
		}
		bindStr := func(dst *string, name, usage string) {
			fs.StringVar(dst, name, *dst, usage)
			fs.StringVar(dst, "test."+name, *dst, usage)
		}
		fs.BoolVar(&c.testC, "c", false, "compile the test binary but do not run it")
		fs.BoolVar(&c.vPkgFlag, "test.v", false, "verbose test output")
		bindBool(&c.testShort, "short", "run shorter tests")
		bindStr(&c.testRun, "run", "run only tests matching pattern")
		bindStr(&c.testSkip, "skip", "skip tests matching pattern")
		bindStr(&c.testList, "list", "list tests matching pattern")
		bindStr(&c.testBench, "bench", "run benchmarks matching regular expression")
		bindStr(&c.testBenchTime, "benchtime", "run each benchmark for duration t")
		bindBool(&c.testBenchMem, "benchmem", "print memory allocations for benchmarks")
		bindBool(&c.testFailFast, "failfast", "do not start new tests after the first failure")
		bindBool(&c.testJSON, "json", "convert test output to JSON")
		bindStr(&c.testShuffle, "shuffle", "randomize execution order of tests and benchmarks")
		bindBool(&c.testFullPath, "fullpath", "show full file names in error messages")
		bindStr(&c.testCoverProfile, "coverprofile", "write coverage profile to file")
		bindStr(&c.testCPUProfile, "cpuprofile", "write CPU profile to file")
		bindStr(&c.testMemProfile, "memprofile", "write memory profile to file")
		bindStr(&c.testOutputDir, "outputdir", "directory for profile outputs")
		bindBool(&c.testArtifacts, "artifacts", "retain test artifacts")
		bindBool(&c.testPanicOnExit0, "paniconexit0", "panic on os.Exit(0) during test")
		bindStr(&c.testLogFile, "testlogfile", "write test action log to file")
		bindStr(&c.testGoCoverDir, "gocoverdir", "write coverage data to directory")
		fs.StringVar(&c.timeoutFlag, "test.timeout", "", "test execution timeout")
		fs.Func("count", "run each test n times", func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil {
				return err
			}
			c.testCount = n
			c.testCountSet = true
			return nil
		})
		fs.Func("test.count", "run each test n times", func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil {
				return err
			}
			c.testCount = n
			c.testCountSet = true
			return nil
		})
		fs.IntVar(&c.testParallel, "parallel", 0, "allow parallel execution of tests")
		fs.IntVar(&c.testParallel, "test.parallel", 0, "allow parallel execution of tests")
		memRateFn := func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil {
				return err
			}
			c.testMemProfileRate = n
			c.testMemRateSet = true
			return nil
		}
		fs.Func("memprofilerate", "memory profiling sample rate (only 1 supported)", memRateFn)
		fs.Func("test.memprofilerate", "memory profiling sample rate (only 1 supported)", memRateFn)
		bindStr(&c.testCPU, "cpu", "comma-separated list of GOMAXPROCS values for test execution")
		bindStr(&c.testBlockProfile, "blockprofile", "write goroutine blocking profile to file")
		blockRateFn := func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil {
				return err
			}
			c.testBlockProfileRate = n
			c.testBlockRateSet = true
			return nil
		}
		fs.Func("blockprofilerate", "control detail provided in goroutine blocking profiles", blockRateFn)
		fs.Func("test.blockprofilerate", "control detail provided in goroutine blocking profiles", blockRateFn)
		bindStr(&c.testMutexProfile, "mutexprofile", "write mutex contention profile to file")
		mutexFracFn := func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil {
				return err
			}
			c.testMutexProfileFraction = n
			c.testMutexFracSet = true
			return nil
		}
		fs.Func("mutexprofilefraction", "sample 1 in n stack traces of goroutines holding a contended mutex", mutexFracFn)
		fs.Func("test.mutexprofilefraction", "sample 1 in n stack traces of goroutines holding a contended mutex", mutexFracFn)
		bindStr(&c.testTrace, "trace", "write execution trace to file")
		bindStr(&c.testFuzz, "fuzz", "run fuzz test matching regular expression")
		bindStr(&c.testFuzzTime, "fuzztime", "time to spend fuzzing")
		bindStr(&c.testFuzzMinimizeTime, "fuzzminimizetime", "time to spend minimizing a failing fuzz input")
		bindBool(&c.testFuzzWorker, "fuzzworker", "internal fuzz worker mode")
		bindStr(&c.testFuzzCacheDir, "fuzzcachedir", "directory where interesting fuzzing inputs are stored")
		fs.StringVar(&c.testVet, "vet", "", "configure invocation of go vet during llgo2 test (or off)")

		for name, isBool := range unsupportedTestFlags {
			bare := strings.TrimPrefix(name, "-")
			fs.Var(&unsupportedFlagValue{name: name, isBool: isBool}, bare, "unsupported")
			fs.Var(&unsupportedFlagValue{name: "-test." + bare, isBool: isBool}, "test."+bare, "unsupported")
		}
	}

	if err := fs.Parse(parseInput); err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		return nil, err
	}
	if sub != "test" {
		c.pkgArgs = fs.Args()
	}

	// Early validation before any package loading.
	if err := validateCLIFlags(c); err != nil {
		return nil, err
	}
	return c, nil
}

func validateCLIFlags(c *cliBuildFlags) error {
	if c.raceFlag && c.asanFlag {
		return fmt.Errorf("-race and -asan cannot be enabled at the same time")
	}
	if c.ltoPassPlugin != "" && c.lto.mode != "full" {
		return fmt.Errorf("-lto-pass-plugin requires -lto=full")
	}
	if strings.EqualFold(c.backendFlag, "kova") {
		if c.lto.mode == "full" {
			return fmt.Errorf("-lto=full is not supported with -backend=kova (use -lto or -lto=thin)")
		}
		if c.raceFlag || c.asanFlag {
			return fmt.Errorf("-race and -asan are not supported with -backend=kova")
		}
		if c.pgoGenFlag != "" {
			return fmt.Errorf("-pgo-gen is not supported with -backend=kova")
		}
	}
	if c.sizeFormat != "text" && c.sizeFormat != "json" {
		return fmt.Errorf("invalid -size-format %q (expected text or json)", c.sizeFormat)
	}
	if c.sizeLevel != "full" && c.sizeLevel != "module" && c.sizeLevel != "package" {
		return fmt.Errorf("invalid -size-level %q (expected full, module, or package)", c.sizeLevel)
	}
	switch c.pclntabMode {
	case "embedded", "external", "none":
	default:
		return fmt.Errorf("invalid -pclntab value %q (expected embedded, external, or none)", c.pclntabMode)
	}
	switch c.pclntabLoad {
	case "lazy", "required", "background", "none":
	default:
		return fmt.Errorf("invalid -pclntab-load value %q (expected lazy, required, background, or none)", c.pclntabLoad)
	}
	switch c.wasmStrip {
	case "none", "debug", "all":
	default:
		return fmt.Errorf("invalid -wasm-strip value %q (expected none, debug, or all)", c.wasmStrip)
	}
	if c.debugArtifact != "" {
		switch c.debugArtifact {
		case "embedded", "external", "host", "none":
		default:
			return fmt.Errorf("invalid -debug-artifact value %q (expected embedded, external, host, or none)", c.debugArtifact)
		}
	}
	if c.coverMode != "" {
		switch c.coverMode {
		case "set", "count", "atomic":
			c.coverFlag = true
		default:
			return fmt.Errorf("invalid -covermode %q (expected set, count, or atomic)", c.coverMode)
		}
	}
	if c.coverPkg != "" {
		c.coverFlag = true
	}
	if c.buildModeFlag != "" {
		switch c.buildModeFlag {
		case "default", "exe", "c-archive", "c-shared":
		default:
			return fmt.Errorf("unsupported -buildmode=%q (supported: exe, c-archive, c-shared)", c.buildModeFlag)
		}
	}
	if c.modFlag != "" {
		switch c.modFlag {
		case "readonly", "vendor", "mod":
		default:
			return fmt.Errorf("invalid -mod=%q (expected readonly, vendor, or mod)", c.modFlag)
		}
		if c.modFlag == "mod" && isWorkspaceActive() {
			return fmt.Errorf("-mod=mod cannot be used in workspace mode (GOWORK active)")
		}
	}
	if c.timeoutFlag != "" {
		if _, err := time.ParseDuration(c.timeoutFlag); err != nil {
			return fmt.Errorf("invalid -timeout %q: %w", c.timeoutFlag, err)
		}
	}

	// Parse & validate -gcflags and -ldflags early.
	gcSpec, err := driver.ParseGCFlags(c.gcFlagsFlag)
	if err != nil {
		return err
	}
	c.gcSpec = gcSpec
	if gcSpec.Lang != "" {
		c.goVer = gcSpec.Lang
	}
	if gcSpec.DisableOpt {
		c.optFlag = "0"
	}
	ldSpec, err := driver.ParseLDFlagsFull(c.ldFlagsFlag)
	if err != nil {
		return err
	}
	c.ldSpec = ldSpec

	// Subcommand-specific early checks.
	if c.sub == "run" || c.sub == "install" {
		for _, a := range c.pkgArgs {
			if strings.Contains(a, "@") && !strings.HasPrefix(a, ".") && !strings.HasPrefix(a, "/") {
				return fmt.Errorf("%s %s: versioned package@version syntax is not supported by llgo2", c.sub, a)
			}
			if c.sub == "run" && strings.HasSuffix(a, "_test.go") {
				return fmt.Errorf("cannot run %s: _test.go files are not supported by llgo2 run (use llgo2 test)", a)
			}
		}
	}
	if c.sub == "test" {
		if c.testMemRateSet && c.testMemProfileRate != 1 {
			return fmt.Errorf("-memprofilerate=%d is not supported by llgo2 (only 1 is supported)", c.testMemProfileRate)
		}
		if (c.buildModeFlag == "c-archive" || c.buildModeFlag == "c-shared") && !c.testC {
			return fmt.Errorf("-buildmode=%s with llgo2 test requires -c", c.buildModeFlag)
		}
	}
	return nil
}

func isWorkspaceActive() bool {
	if gw := strings.TrimSpace(os.Getenv("GOWORK")); gw != "" {
		return gw != "off"
	}
	wd, err := os.Getwd()
	if err != nil {
		return false
	}
	for {
		if st, err := os.Stat(filepath.Join(wd, "go.work")); err == nil && !st.IsDir() {
			return true
		}
		parent := filepath.Dir(wd)
		if parent == wd {
			return false
		}
		wd = parent
	}
}

func resolveOptLevel(c *cliBuildFlags, pgoProfile string) backend.OptLevel {
	opt := parseOpt(c.optFlag)
	if !c.gcSpec.DisableOpt && (c.lto.Enabled() || pgoProfile != "" || c.pgoGenFlag != "") && opt == backend.OptO0 {
		opt = backend.OptO2
	}
	return opt
}
