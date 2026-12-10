package driver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/driver/builddag"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/target"
)

// TestModuleRequest configures `llgo2 test` execution for a Go package directory.
type TestModuleRequest struct {
	PkgDir      string
	GOROOT      string
	Target      *target.Spec
	Backend     backend.Backend
	Opts        backend.Options
	CacheDir    string
	RuntimeC        string
	ExtraLibs       []string
	Args            []string
	ExecCmd         []string // Optional -exec command wrapper
	BuildMode       string   // "", "exe", "c-archive", "c-shared"
	CompileOnly     bool
	KeepBinary      bool   // Keep compiled test binary at OutputPath (e.g. -o / -cpuprofile / -memprofile)
	OutputPath      string
	Overlay         map[string]string
	ModFile         string
	ModMode         string
	ForceRebuild    bool
	VerbosePkgs     bool
	StringOverrides map[string]string
	FieldTrackSym   string
	StripEnvGOFLAGS bool          // Strip GOFLAGS from test binary child environment
	Session         *BuildSession // Optional shared session across multi-package test runs
}

// TestResult holds the combined output, timing, and exit code of a `llgo2 test` run.
type TestResult struct {
	PkgDir   string
	Tests    []string
	Output   string
	ExitCode int
	Duration time.Duration
	BuildErr error
}

// BuiltTestBinary represents a compiled test binary ready for execution.
type BuiltTestBinary struct {
	PkgDir     string
	AbsPkgDir  string
	BinPath    string
	TmpDir     string
	KeepBinary bool
	AllTests   []string
	Target     *target.Spec

	cleanOnce sync.Once
}

// Cleanup removes the temporary build directory associated with this test binary.
// Safe to call multiple times.
func (b *BuiltTestBinary) Cleanup() {
	if b == nil {
		return
	}
	b.cleanOnce.Do(func() {
		if b.TmpDir != "" {
			_ = os.RemoveAll(b.TmpDir)
		}
	})
}

// TestBatchOptions controls Go-style unified compile+run DAG execution across
// multiple packages in RunTestBatch.
type TestBatchOptions struct {
	Workers           int           // Unified concurrency limit across compile, link, and test runs (<=0 defaults to LLGO2_JOBS/GOMAXPROCS)
	FailFast          bool          // Stop starting new builds/runs after the first failure
	SharedStdlibCache bool          // Keep safe stdlib packages intact so .o caches reuse across all test binaries
	PerPkgTimeout     time.Duration // Optional hard wall-clock timeout per test binary execution
	OnResult          func(idx int, res *TestResult)
}

type discoveredTests struct {
	pkgName    string
	tests      []string
	benchmarks []string
	fuzzes     []string
	hasMain    bool
}

// TestModule discovers internal (`package foo`) and external (`package foo_test`)
// `*_test.go` tests in req.PkgDir, synthesizes a Go-compatible testmain invoking
// unmodified GOROOT `testing.MainStart(testdeps.TestDeps{}, ...)`, compiles it
// with BuildModule (preserving Plan 9 .s files and export_test.go hooks), runs
// it with working directory req.PkgDir, and returns the combined results.
func TestModule(req TestModuleRequest) (*TestResult, error) {
	built, err := BuildTestBinary(req)
	if err != nil {
		return nil, err
	}
	defer built.Cleanup()
	if req.CompileOnly {
		return &TestResult{PkgDir: req.PkgDir, Tests: built.AllTests}, nil
	}
	return RunBuiltTestBinary(context.Background(), built, req)
}

// BuildTestBinary compiles the test binary for req.PkgDir without executing it.
// Callers must invoke built.Cleanup() once execution finishes.
func BuildTestBinary(req TestModuleRequest) (*BuiltTestBinary, error) {
	if req.Backend == nil {
		return nil, fmt.Errorf("driver: Backend is required")
	}
	absPkgDir, err := filepath.Abs(req.PkgDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(absPkgDir)
	if err != nil {
		return nil, fmt.Errorf("driver: read test dir %s: %w", absPkgDir, err)
	}

	tmpDir, err := os.MkdirTemp("", "llgo2-test-*")
	if err != nil {
		return nil, err
	}
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	// Determine canonical import path, module root, and Go version for absPkgDir.
	impPath, isStd, modInfo := resolveTestPackageIdentity(absPkgDir, req.GOROOT)
	goVer := modInfo.GoVersion
	if isStd {
		if m := detectGOROOTMinor(req.GOROOT); m >= 20 {
			goVer = fmt.Sprintf("go1.%d", m)
		} else {
			goVer = "go1.27"
		}
	}
	if req.Opts.GOROOTMinor == 0 && req.GOROOT != "" {
		req.Opts.GOROOTMinor = detectGOROOTMinor(req.GOROOT)
	}

	filterLoader := NewLoader(modInfo, req.GOROOT, req.Target, nil)

	var prodSources []frontend.SourceFile
	var intTestSources []frontend.SourceFile
	var extTestSources []frontend.SourceFile
	var asmFiles []frontend.SourceFile
	var prodPkgName string
	var extPkgName string

	var intTests, extTests []string
	var intBenches, extBenches []string
	var intFuzzes, extFuzzes []string
	hasIntTestMain := false
	hasExtTestMain := false

	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() {
			continue
		}
		fullPath := filepath.Join(absPkgDir, name)
		if strings.HasSuffix(name, ".s") {
			if !filterLoader.matchFilenameOSArch(name) {
				continue
			}
			raw, rerr := os.ReadFile(fullPath)
			if rerr != nil {
				return nil, rerr
			}
			src := string(raw)
			if !filterLoader.matchBuildConstraint(src) {
				continue
			}
			asmFiles = append(asmFiles, frontend.SourceFile{Name: fullPath, Src: src})
			continue
		}
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		isTestFile := strings.HasSuffix(name, "_test.go")
		if isTestFile {
			if !filterLoader.matchFilenameOSArch(strings.TrimSuffix(name, "_test.go") + ".go") {
				continue
			}
		} else if !filterLoader.matchFilenameOSArch(name) {
			continue
		}
		raw, rerr := os.ReadFile(fullPath)
		if rerr != nil {
			return nil, rerr
		}
		src := string(raw)
		if !filterLoader.matchBuildConstraint(src) {
			continue
		}
		if !isTestFile {
			if prodPkgName == "" {
				if pn := parsePkgName(fullPath, src); pn != "" {
					prodPkgName = pn
				}
			}
			prodSources = append(prodSources, frontend.SourceFile{Name: fullPath, Src: src})
			continue
		}
		dt, derr := discoverTestsInFile(fullPath, src)
		if derr != nil {
			return nil, fmt.Errorf("driver: parse test file %s: %w", name, derr)
		}
		if strings.HasSuffix(dt.pkgName, "_test") && dt.pkgName != prodPkgName {
			extPkgName = dt.pkgName
			extTestSources = append(extTestSources, frontend.SourceFile{Name: fullPath, Src: src})
			extTests = append(extTests, dt.tests...)
			extBenches = append(extBenches, dt.benchmarks...)
			extFuzzes = append(extFuzzes, dt.fuzzes...)
			if dt.hasMain {
				hasExtTestMain = true
			}
		} else {
			if prodPkgName == "" {
				prodPkgName = dt.pkgName
			}
			intTestSources = append(intTestSources, frontend.SourceFile{Name: fullPath, Src: src})
			intTests = append(intTests, dt.tests...)
			intBenches = append(intBenches, dt.benchmarks...)
			intFuzzes = append(intFuzzes, dt.fuzzes...)
			if dt.hasMain {
				hasIntTestMain = true
			}
		}
	}

	// Preserve sorted-filename + declaration discovery order (matching `go test`),
	// so tests that mutate package-level state (e.g. google/uuid TestRandPool)
	// execute in the exact order Go's test runner uses.
	allTestNames := make([]string, 0, len(intTests)+len(extTests))
	allTestNames = append(allTestNames, intTests...)
	allTestNames = append(allTestNames, extTests...)

	// Build ExtraPkgs: augmented internal package (prod + internal _test.go + .s)
	// and optional external _test package.
	extraPkgs := make(map[string]*PackageFiles)
	augSources := make([]frontend.SourceFile, 0, len(prodSources)+len(intTestSources))
	augSources = append(augSources, prodSources...)
	augSources = append(augSources, intTestSources...)
	if prodPkgName == "main" {
		// Rename package main -> llgo2undertest so testmain can import it cleanly.
		for i := range augSources {
			augSources[i].Src = rewritePackageDecl(augSources[i].Src, "llgo2undertest")
		}
	}
	if len(augSources) > 0 {
		augImps, augHasC := collectImportsFromSources(augSources)
		extraPkgs[impPath] = &PackageFiles{
			ImportPath: impPath,
			Dir:        absPkgDir,
			IsStd:      isStd,
			GoVersion:  goVer,
			Sources:    augSources,
			AsmFiles:   asmFiles,
			Imports:    augImps,
			HasImportC: augHasC,
		}
	}

	extImpPath := impPath + "_test"
	if len(extTestSources) > 0 {
		_ = extPkgName
		extImps, extHasC := collectImportsFromSources(extTestSources)
		extraPkgs[extImpPath] = &PackageFiles{
			ImportPath: extImpPath,
			Dir:        absPkgDir,
			IsStd:      isStd,
			GoVersion:  goVer,
			Sources:    extTestSources,
			Imports:    extImps,
			HasImportC: extHasC,
		}
	}

	// Synthesize Go-standard testmain invoking unmodified GOROOT testing.MainStart.
	workDir := filepath.Join(tmpDir, "testmain")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return nil, err
	}
	var goModBuf strings.Builder
	fmt.Fprintf(&goModBuf, "module llgo2_testmain\n\ngo %s\n", strings.TrimPrefix(goVer, "go"))
	if !isStd && modInfo.Module != "" && modInfo.RootDir != "" {
		fmt.Fprintf(&goModBuf, "\nreplace %s => %s\n", modInfo.Module, modInfo.RootDir)
	}
	for oldMod, newDir := range modInfo.Replaces {
		fmt.Fprintf(&goModBuf, "replace %s => %s\n", oldMod, newDir)
	}
	for oldMod, rep := range modInfo.ModReplaces {
		fmt.Fprintf(&goModBuf, "replace %s => %s %s\n", oldMod, rep[0], rep[1])
	}
	if len(modInfo.Requires) > 0 {
		goModBuf.WriteString("\nrequire (\n")
		reqKeys := make([]string, 0, len(modInfo.Requires))
		for k := range modInfo.Requires {
			reqKeys = append(reqKeys, k)
		}
		sort.Strings(reqKeys)
		for _, k := range reqKeys {
			fmt.Fprintf(&goModBuf, "\t%s %s\n", k, modInfo.Requires[k])
		}
		goModBuf.WriteString(")\n")
	}
	if err := os.WriteFile(filepath.Join(workDir, "go.mod"), []byte(goModBuf.String()), 0o644); err != nil {
		return nil, err
	}

	needIntPkg := len(intTests) > 0 || len(intBenches) > 0 || len(intFuzzes) > 0 || hasIntTestMain
	needExtPkg := len(extTests) > 0 || len(extBenches) > 0 || len(extFuzzes) > 0 || hasExtTestMain

	var mainSrc strings.Builder
	mainSrc.WriteString("package main\n\nimport (\n")
	mainSrc.WriteString("\t\"os\"\n")
	mainSrc.WriteString("\t\"testing\"\n")
	mainSrc.WriteString("\t\"testing/internal/testdeps\"\n")
	mainSrc.WriteString("\t_ \"unsafe\"\n")
	if needIntPkg {
		fmt.Fprintf(&mainSrc, "\t_testpkg %q\n", impPath)
	} else if len(augSources) > 0 {
		fmt.Fprintf(&mainSrc, "\t_ %q\n", impPath)
	}
	if needExtPkg {
		fmt.Fprintf(&mainSrc, "\t_extpkg %q\n", extImpPath)
	} else if len(extTestSources) > 0 {
		fmt.Fprintf(&mainSrc, "\t_ %q\n", extImpPath)
	}
	mainSrc.WriteString(")\n\n")
	mainSrc.WriteString("var tests = []testing.InternalTest{\n")
	for _, tn := range intTests {
		fmt.Fprintf(&mainSrc, "\t{Name: %q, F: _testpkg.%s},\n", tn, tn)
	}
	for _, tn := range extTests {
		fmt.Fprintf(&mainSrc, "\t{Name: %q, F: _extpkg.%s},\n", tn, tn)
	}
	mainSrc.WriteString("}\n\n")
	mainSrc.WriteString("var benchmarks = []testing.InternalBenchmark{\n")
	for _, bn := range intBenches {
		fmt.Fprintf(&mainSrc, "\t{Name: %q, F: _testpkg.%s},\n", bn, bn)
	}
	for _, bn := range extBenches {
		fmt.Fprintf(&mainSrc, "\t{Name: %q, F: _extpkg.%s},\n", bn, bn)
	}
	mainSrc.WriteString("}\n\n")
	mainSrc.WriteString("var fuzzTargets = []testing.InternalFuzzTarget{\n")
	for _, fn := range intFuzzes {
		fmt.Fprintf(&mainSrc, "\t{Name: %q, Fn: _testpkg.%s},\n", fn, fn)
	}
	for _, fn := range extFuzzes {
		fmt.Fprintf(&mainSrc, "\t{Name: %q, Fn: _extpkg.%s},\n", fn, fn)
	}
	mainSrc.WriteString("}\n\n")
	mainSrc.WriteString("//go:linkname llgo2TestBinary testing.testBinary\nvar llgo2TestBinary string\n\nfunc init() { llgo2TestBinary = \"1\" }\n\nfunc main() {\n")
	mainSrc.WriteString("\tm := testing.MainStart(testdeps.TestDeps{}, tests, benchmarks, fuzzTargets, nil)\n")
	if hasIntTestMain {
		mainSrc.WriteString("\t_testpkg.TestMain(m)\n\tos.Exit(0)\n")
	} else if hasExtTestMain {
		mainSrc.WriteString("\t_extpkg.TestMain(m)\n\tos.Exit(0)\n")
	} else {
		mainSrc.WriteString("\tos.Exit(m.Run())\n")
	}
	mainSrc.WriteString("}\n")

	if err := os.WriteFile(filepath.Join(workDir, "main.go"), []byte(mainSrc.String()), 0o644); err != nil {
		return nil, err
	}

	exeSuffix := ""
	if req.Target != nil && req.Target.GOOS == "windows" {
		exeSuffix = ".exe"
	} else if req.Target != nil && req.Target.IsWasm() {
		if req.Target.WasmProvider == "emscripten" || req.Target.WasmProfile == target.WasmJ32 || req.Target.WasmProfile == target.WasmJ64 {
			exeSuffix = ".js"
		} else {
			exeSuffix = ".wasm"
		}
	}
	binPath := filepath.Join(tmpDir, "test.bin"+exeSuffix)
	if req.CompileOnly || req.KeepBinary {
		if req.OutputPath != "" {
			if abs, aerr := filepath.Abs(req.OutputPath); aerr == nil {
				binPath = abs
			} else {
				binPath = req.OutputPath
			}
		} else {
			binPath = filepath.Join(absPkgDir, filepath.Base(absPkgDir)+".test"+exeSuffix)
		}
	}
	opts := req.Opts
	opts.EmitObject = true
	_, err = BuildModule(BuildModuleRequest{
		ModuleDir:       workDir,
		EntryPkg:        ".",
		GOROOT:          req.GOROOT,
		Target:          req.Target,
		Backend:         req.Backend,
		Opts:            opts,
		CacheDir:        req.CacheDir,
		Overlay:         req.Overlay,
		ExtraPkgs:       extraPkgs,
		ModFile:         req.ModFile,
		ModMode:         req.ModMode,
		BuildMode:       req.BuildMode,
		ForceRebuild:    req.ForceRebuild,
		VerbosePkgs:     req.VerbosePkgs,
		RuntimeC:        req.RuntimeC,
		ExtraLibs:       req.ExtraLibs,
		OutputPath:      binPath,
		StringOverrides: req.StringOverrides,
		FieldTrackSym:   req.FieldTrackSym,
		Session:         req.Session,
	})
	if err != nil {
		return nil, err
	}
	keepTmp = true
	return &BuiltTestBinary{
		PkgDir:     req.PkgDir,
		AbsPkgDir:  absPkgDir,
		BinPath:    binPath,
		TmpDir:     tmpDir,
		KeepBinary: req.CompileOnly || req.KeepBinary,
		AllTests:   allTestNames,
		Target:     req.Target,
	}, nil
}

// RunBuiltTestBinary executes a previously compiled BuiltTestBinary under ctx.
func RunBuiltTestBinary(ctx context.Context, built *BuiltTestBinary, req TestModuleRequest) (*TestResult, error) {
	if built == nil {
		return nil, fmt.Errorf("driver: nil BuiltTestBinary")
	}
	runArgs := append([]string(nil), req.Args...)
	if len(runArgs) == 0 {
		runArgs = []string{"-test.v"}
	}
	hasTimeout := false
	for _, a := range runArgs {
		if a == "-test.timeout" || strings.HasPrefix(a, "-test.timeout=") {
			hasTimeout = true
			break
		}
	}
	if !hasTimeout {
		runArgs = append(runArgs, "-test.timeout=10m0s")
	}
	execBin := built.BinPath
	execArgs := runArgs
	if len(req.ExecCmd) > 0 {
		execBin = req.ExecCmd[0]
		execArgs = make([]string, 0, len(req.ExecCmd)+len(runArgs))
		execArgs = append(execArgs, req.ExecCmd[1:]...)
		execArgs = append(execArgs, built.BinPath)
		execArgs = append(execArgs, runArgs...)
	} else if built.Target != nil && built.Target.IsWasm() {
		if built.Target.WasmProvider == "gojs" {
			runnerPath := filepath.Join(built.TmpDir, "gojs_runner.cjs")
			_ = os.WriteFile(runnerPath, []byte(GoJSRunnerScript), 0o644)
			execBin = "node"
			execArgs = make([]string, 0, len(runArgs)+3)
			if nodeSupportsExnref() {
				execArgs = append(execArgs, "--experimental-wasm-exnref")
			}
			execArgs = append(execArgs, runnerPath, built.BinPath)
			execArgs = append(execArgs, runArgs...)
		} else if built.Target.WasmProvider == "emscripten" || built.Target.WasmProfile == target.WasmJ32 || built.Target.WasmProfile == target.WasmJ64 {
			execBin = "node"
			execArgs = make([]string, 0, len(runArgs)+1)
			execArgs = append(execArgs, built.BinPath)
			execArgs = append(execArgs, runArgs...)
		} else {
			execBin = "wasmtime"
			execArgs = make([]string, 0, len(runArgs)+4)
			execArgs = append(execArgs, "run", "--dir=.", built.BinPath)
			execArgs = append(execArgs, runArgs...)
		}
	}
	t0 := time.Now()
	out, runErr := runTestBinary(ctx, execBin, built.AbsPkgDir, execArgs, req.StripEnvGOFLAGS)
	dur := time.Since(t0)
	res := &TestResult{
		PkgDir:   built.PkgDir,
		Tests:    built.AllTests,
		Output:   string(out),
		Duration: dur,
	}
	if runErr != nil {
		if errors.Is(runErr, context.DeadlineExceeded) {
			res.ExitCode = 124
			if res.Output != "" && !strings.HasSuffix(res.Output, "\n") {
				res.Output += "\n"
			}
			res.Output += fmt.Sprintf("*** Test killed: timed out after %v ***\n", dur.Round(time.Millisecond))
			return res, nil
		}
		if ee, ok := runErr.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			return res, runErr
		}
	}
	return res, nil
}

var errBatchFailFast = errors.New("driver: test batch failfast")

// RunTestBatch compiles and executes multiple test packages inside one unified
// Go-style build+run DAG sharing a single BuildSession (export cache, in-memory
// HIR/reach cache, singleflight object/runtime deduplication, and unified -p
// concurrency semaphore across LLVM compiles, linkers, and test executions).
//
// Like `go test`, ready `run:i` actions take priority over starting new
// `build:j` actions so results stream immediately and temporary binaries are
// cleaned up as soon as each package completes.
func RunTestBatch(ctx context.Context, reqs []TestModuleRequest, opts TestBatchOptions) ([]*TestResult, error) {
	if len(reqs) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sess := reqs[0].Session
	if sess == nil {
		sess = NewBuildSession(reqs[0].CacheDir, opts.Workers, opts.SharedStdlibCache)
	}
	workers := sess.Workers
	if workers < 1 {
		workers = 1
	}

	results := make([]*TestResult, len(reqs))
	built := make([]*BuiltTestBinary, len(reqs))
	var outMu sync.Mutex
	report := func(idx int, res *TestResult) {
		results[idx] = res
		if opts.OnResult != nil {
			outMu.Lock()
			opts.OnResult(idx, res)
			outMu.Unlock()
		}
	}
	defer func() {
		for _, b := range built {
			if b != nil {
				b.Cleanup()
			}
		}
	}()

	// Warmup: build package 0 first at full worker parallelism so shared core
	// stdlib packages (runtime, testing, fmt, os, reflect, llgo2_rt.a) compile
	// once into the shared BuildSession + disk cache before fanning out builds.
	startIdx := 0
	var nodes []builddag.Node
	if len(reqs) > 1 {
		warmReq := reqs[0]
		warmReq.Session = sess
		b0, err0 := BuildTestBinary(warmReq)
		if err0 != nil {
			res0 := &TestResult{PkgDir: warmReq.PkgDir, ExitCode: 1, BuildErr: err0}
			report(0, res0)
			if opts.FailFast {
				return results, nil
			}
		} else if warmReq.CompileOnly {
			b0.Cleanup()
			report(0, &TestResult{PkgDir: warmReq.PkgDir, Tests: b0.AllTests})
		} else {
			built[0] = b0
			nodes = append(nodes, builddag.Node{ID: "run:0", Priority: 10})
		}
		startIdx = 1
	}

	for i := startIdx; i < len(reqs); i++ {
		bID := "build:" + strconv.Itoa(i)
		nodes = append(nodes, builddag.Node{ID: bID, Priority: 0})
		if !reqs[i].CompileOnly {
			rID := "run:" + strconv.Itoa(i)
			nodes = append(nodes, builddag.Node{ID: rID, Deps: []string{bID}, Priority: 10})
		}
	}

	dagErr := builddag.Run(ctx, nodes, workers, func(runCtx context.Context, id string) error {
		if strings.HasPrefix(id, "build:") {
			idx, _ := strconv.Atoi(strings.TrimPrefix(id, "build:"))
			r := reqs[idx]
			r.Session = sess
			b, err := BuildTestBinary(r)
			if err != nil {
				report(idx, &TestResult{PkgDir: r.PkgDir, ExitCode: 1, BuildErr: err})
				if opts.FailFast {
					return errBatchFailFast
				}
				return nil
			}
			if r.CompileOnly {
				b.Cleanup()
				report(idx, &TestResult{PkgDir: r.PkgDir, Tests: b.AllTests})
				return nil
			}
			built[idx] = b
			return nil
		}
		if strings.HasPrefix(id, "run:") {
			idx, _ := strconv.Atoi(strings.TrimPrefix(id, "run:"))
			b := built[idx]
			if b == nil {
				return nil // build failed earlier
			}
			defer b.Cleanup()
			r := reqs[idx]
			execCtx := runCtx
			var cancel context.CancelFunc
			if opts.PerPkgTimeout > 0 {
				execCtx, cancel = context.WithTimeout(runCtx, opts.PerPkgTimeout)
				defer cancel()
			}
			// Acquire unified concurrency slot so active compiles + linkers +
			// running test binaries strictly obey -p.
			select {
			case sess.Sem <- struct{}{}:
			case <-runCtx.Done():
				return runCtx.Err()
			}
			res, err := RunBuiltTestBinary(execCtx, b, r)
			<-sess.Sem
			if err != nil {
				if runCtx.Err() != nil {
					return runCtx.Err()
				}
				res = &TestResult{PkgDir: r.PkgDir, Tests: b.AllTests, ExitCode: 1, BuildErr: err}
			}
			report(idx, res)
			if opts.FailFast && (res.ExitCode != 0 || res.BuildErr != nil) {
				return errBatchFailFast
			}
			return nil
		}
		return nil
	})
	if dagErr != nil && !errors.Is(dagErr, errBatchFailFast) && !errors.Is(dagErr, context.Canceled) {
		return results, dagErr
	}
	return results, nil
}

var (
	nodeExnrefOnce sync.Once
	nodeExnrefOK   bool
)

func nodeSupportsExnref() bool {
	nodeExnrefOnce.Do(func() {
		nodeExnrefOK = exec.Command("node", "--experimental-wasm-exnref", "-e", "").Run() == nil
	})
	return nodeExnrefOK
}

func resolveTestPackageIdentity(absPkgDir, goroot string) (impPath string, isStd bool, modInfo *ModuleInfo) {
	if goroot != "" {
		stdSrc := filepath.Clean(filepath.Join(goroot, "src"))
		if rel, err := filepath.Rel(stdSrc, absPkgDir); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
			return filepath.ToSlash(rel), true, &ModuleInfo{
				Module:    "std",
				GoVersion: "go1.27",
				RootDir:   stdSrc,
				Replaces:  map[string]string{},
			}
		}
	}
	// Walk upward looking for go.mod.
	if modDir, ok := findEnclosingGoMod(absPkgDir, false); ok {
		if mi, perr := ParseGoMod(modDir); perr == nil {
			rel, rerr := filepath.Rel(modDir, absPkgDir)
			if rerr == nil && rel == "." {
				return mi.Module, false, mi
			}
			if rerr == nil && !strings.HasPrefix(rel, "..") {
				return mi.Module + "/" + filepath.ToSlash(rel), false, mi
			}
		}
	}
	if modCache := resolveGoModCache(); modCache != "" {
		if rel, err := filepath.Rel(modCache, absPkgDir); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
			segs := strings.Split(filepath.ToSlash(rel), "/")
			for i, seg := range segs {
				if modSeg, verSeg, ok := strings.Cut(seg, "@"); ok && modSeg != "" {
					modParts := append(append([]string{}, segs[:i]...), modSeg)
					modPath := unescapeModCachePath(strings.Join(modParts, "/"))
					modVer := unescapeModCachePath(verSeg)
					modRoot := filepath.Join(modCache, filepath.FromSlash(strings.Join(segs[:i+1], "/")))
					pPath := modPath
					if i+1 < len(segs) {
						pPath = modPath + "/" + strings.Join(segs[i+1:], "/")
					}
					return pPath, false, &ModuleInfo{
						Module:    modPath,
						GoVersion: "go1.27",
						RootDir:   modRoot,
						Replaces:  map[string]string{},
						Requires:  map[string]string{modPath: modVer},
					}
				}
			}
		}
	}
	return "llgo2test/pkg", false, &ModuleInfo{
		Module:    "llgo2test",
		GoVersion: "go1.27",
		RootDir:   absPkgDir,
		Replaces:  map[string]string{},
	}
}

func parsePkgName(filename, src string) string {
	f, err := syntax.Parse(syntax.NewFileBase(filename), strings.NewReader(src), nil, nil, 0)
	if err != nil || f == nil || f.PkgName == nil {
		return ""
	}
	return f.PkgName.Value
}

func rewritePackageDecl(src, newPkg string) string {
	lines := strings.Split(src, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "package "))
			// Preserve any trailing comment after package name.
			if idx := strings.IndexAny(rest, " \t/"); idx >= 0 {
				lines[i] = "package " + newPkg + rest[idx:]
			} else {
				lines[i] = "package " + newPkg
			}
			break
		}
	}
	return strings.Join(lines, "\n")
}

func collectImportsFromSources(sources []frontend.SourceFile) ([]string, bool) {
	seen := make(map[string]bool)
	var imps []string
	hasC := false
	for _, sf := range sources {
		f, err := syntax.Parse(syntax.NewFileBase(sf.Name), strings.NewReader(sf.Src), nil, nil, 0)
		if err != nil || f == nil {
			continue
		}
		for _, d := range f.DeclList {
			id, ok := d.(*syntax.ImportDecl)
			if !ok || id.Path == nil {
				continue
			}
			p := strings.Trim(id.Path.Value, "\"`")
			if p == "C" {
				hasC = true
				continue
			}
			if p == "unsafe" || seen[p] {
				continue
			}
			seen[p] = true
			imps = append(imps, p)
		}
	}
	sort.Strings(imps)
	return imps, hasC
}

func discoverTestsInFile(filename, src string) (discoveredTests, error) {
	f, err := syntax.Parse(syntax.NewFileBase(filename), strings.NewReader(src), nil, nil, 0)
	if err != nil {
		return discoveredTests{}, err
	}
	var out discoveredTests
	if f.PkgName != nil {
		out.pkgName = f.PkgName.Value
	}
	for _, d := range f.DeclList {
		fd, ok := d.(*syntax.FuncDecl)
		if !ok || fd.Recv != nil || fd.Name == nil {
			continue
		}
		name := fd.Name.Value
		if fd.Type == nil || len(fd.Type.ParamList) != 1 || len(fd.Type.ResultList) != 0 {
			continue
		}
		if name == "TestMain" {
			out.hasMain = true
			continue
		}
		if strings.HasPrefix(name, "Test") && (len(name) == 4 || !isLowerASCII(name[4])) {
			out.tests = append(out.tests, name)
		} else if strings.HasPrefix(name, "Benchmark") && (len(name) == 9 || !isLowerASCII(name[9])) {
			out.benchmarks = append(out.benchmarks, name)
		} else if strings.HasPrefix(name, "Fuzz") && (len(name) == 4 || !isLowerASCII(name[4])) {
			out.fuzzes = append(out.fuzzes, name)
		}
	}
	return out, nil
}

func isLowerASCII(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func filterOutEnvVar(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}
