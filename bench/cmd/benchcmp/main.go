// Command benchcmp benchmarks llgo2 against locally installed Go compilers
// (go, llgo, tinygo, and marmot if present) across:
//   - Stripped binary size (bytes)
//   - Cold build latency (empty cache)
//   - Warm incremental build latency (source edit with warm stdlib cache)
//   - Runtime performance (median wall time over N runs)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type compiler struct {
	Name        string
	Version     string
	PrepareCold func()
	Build       func(ctx context.Context, pkgDir, outBin, cacheDir, homeDir string) error
}

type buildMetric struct {
	Compiler     string  `json:"compiler"`
	Workload     string  `json:"workload"`
	ColdMs       float64 `json:"cold_ms"`
	WarmMs       float64 `json:"warm_ms"`
	StrippedSize int64   `json:"stripped_bytes"`
	Err          string  `json:"err,omitempty"`
}

type runMetric struct {
	Compiler string  `json:"compiler"`
	Workload string  `json:"workload"`
	MedianMs float64 `json:"median_ms"`
	Err      string  `json:"err,omitempty"`
}

func main() {
	llgo2Root := flag.String("llgo2-root", ".", "path to llgo2 repository root")
	llgo3254Bin := flag.String("llgo-3254", "/tmp/llgo-3254", "optional path to llgo PR #3254 binary")
	llgo3220Bin := flag.String("llgo-3220", "/tmp/llgo-3220", "legacy alias path to llgo PR #3220/#3254 binary")
	llgo3220Root := flag.String("llgo-3220-root", "/Users/lijie/source/goplus/llgo", "LLGO_ROOT for llgo-3254")
	marmotRoot := flag.String("marmot-root", "/tmp/marmot-src", "optional path to marmot repository root")
	onlyFlag := flag.String("only", "", "optional comma-separated list of compiler names to benchmark (e.g. go,llgo2-O2,llgo2-Oz)")
	suiteFlag := flag.String("suite", "core", "comma-separated benchmark suites to run: core, cgo, simd, contention, gc, prod, wasm, embedded, all")
	jsonOut := flag.String("json", "", "optional path to write raw JSON report")
	runs := flag.Int("runs", 3, "number of runtime iterations per workload")
	flag.Parse()

	suites := make(map[string]bool)
	for _, tok := range strings.Split(*suiteFlag, ",") {
		switch s := strings.TrimSpace(strings.ToLower(tok)); s {
		case "":
		case "all":
			suites["core"] = true
			suites["cgo"] = true
			suites["simd"] = true
			suites["contention"] = true
			suites["gc"] = true
			suites["prod"] = true
			suites["wasm"] = true
			suites["embedded"] = true
		default:
			suites[s] = true
		}
	}
	if len(suites) == 0 {
		suites["core"] = true
	}

	absRoot, err := filepath.Abs(*llgo2Root)
	if err != nil {
		panic(err)
	}
	tmpRoot, err := os.MkdirTemp("", "llgo2-benchcmp-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpRoot)

	resolvedLLGoPRBin := *llgo3254Bin
	if _, err := os.Stat(resolvedLLGoPRBin); err != nil && *llgo3220Bin != "" {
		if _, err2 := os.Stat(*llgo3220Bin); err2 == nil {
			resolvedLLGoPRBin = *llgo3220Bin
		}
	}
	compilers := detectCompilers(absRoot, tmpRoot, resolvedLLGoPRBin, *llgo3220Root, *marmotRoot)
	if *onlyFlag != "" {
		want := make(map[string]bool)
		for _, tok := range strings.Split(*onlyFlag, ",") {
			if s := strings.TrimSpace(tok); s != "" {
				want[s] = true
			}
		}
		var filtered []compiler
		for _, c := range compilers {
			if want[c.Name] {
				filtered = append(filtered, c)
			}
		}
		compilers = filtered
	}
	fmt.Printf("# Multi-Compiler Benchmark (%s/%s)\n\n", runtime.GOOS, runtime.GOARCH)
	fmt.Println("Detected compilers:")
	for _, c := range compilers {
		fmt.Printf("- **%s**: `%s`\n", c.Name, c.Version)
	}
	fmt.Println()

	var buildResults []buildMetric
	var runResults []runMetric
	if suites["core"] {
		// 1. Build size + Cold / Warm build benchmarks.
		for _, w := range sizeAndBuildWorkloads {
			var refOut string
			for _, c := range compilers {
				m := runBuildBench(c, w, tmpRoot, &refOut)
				buildResults = append(buildResults, m)
			}
		}

		// 2. Runtime performance benchmarks.
		for _, w := range runtimeWorkloads {
			var refOut string
			for _, c := range compilers {
				m := runPerfBench(c, w, tmpRoot, *runs, &refOut)
				runResults = append(runResults, m)
			}
		}

		printSizeTable(compilers, sizeAndBuildWorkloads, buildResults)
		printColdBuildTable(compilers, sizeAndBuildWorkloads, buildResults)
		printWarmBuildTable(compilers, sizeAndBuildWorkloads, buildResults)
		printRuntimeTable(compilers, runtimeWorkloads, runResults)
	}

	var extraRows []suiteRow
	llgo2Bin := findLLGo2Bin(compilers, absRoot, tmpRoot)
	if suites["cgo"] {
		extraRows = append(extraRows, runCGoSuite(absRoot, llgo2Bin, resolvedLLGoPRBin, *llgo3220Root, *marmotRoot, tmpRoot, *runs)...)
	}
	if suites["simd"] {
		extraRows = append(extraRows, runSIMDSuite(absRoot, llgo2Bin, tmpRoot, *runs)...)
	}
	if suites["contention"] {
		extraRows = append(extraRows, runContentionSuite(absRoot, llgo2Bin, resolvedLLGoPRBin, *llgo3220Root, *marmotRoot, tmpRoot, *runs)...)
	}
	if suites["gc"] {
		extraRows = append(extraRows, runGCSuite(compilers, tmpRoot, *runs)...)
	}
	if suites["prod"] {
		extraRows = append(extraRows, runProdSuite(compilers, tmpRoot, *runs)...)
	}
	if suites["wasm"] {
		extraRows = append(extraRows, runWasmSuite(absRoot, llgo2Bin, tmpRoot, *runs)...)
	}
	if suites["embedded"] {
		extraRows = append(extraRows, runEmbeddedSuite(absRoot, llgo2Bin, tmpRoot, *runs)...)
	}

	if *jsonOut != "" {
		report := map[string]any{
			"platform":  runtime.GOOS + "/" + runtime.GOARCH,
			"compilers": compilers,
			"build":     buildResults,
			"runtime":   runResults,
			"suites":    extraRows,
		}
		data, _ := json.MarshalIndent(report, "", "  ")
		_ = os.WriteFile(*jsonOut, data, 0o644)
	}
}

func detectCompilers(llgo2Root, tmpRoot, llgo3220Bin, llgo3220Root, marmotRoot string) []compiler {
	realGOPATH := os.Getenv("GOPATH")
	if realGOPATH == "" {
		if out, err := exec.Command("go", "env", "GOPATH").Output(); err == nil {
			realGOPATH = strings.TrimSpace(string(out))
		}
	}
	baseEnv := func(cacheDir, homeDir string) []string {
		var env []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "GOCACHE=") ||
				strings.HasPrefix(kv, "HOME=") ||
				strings.HasPrefix(kv, "LLGO2_CACHE=") ||
				strings.HasPrefix(kv, "LLGO2_ROOT=") ||
				strings.HasPrefix(kv, "TINYGO_CACHE=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env,
			"GOCACHE="+cacheDir,
			"LLGO2_CACHE="+cacheDir,
			"TINYGO_CACHE="+cacheDir,
			"LLGO2_ROOT="+llgo2Root,
			"HOME="+homeDir,
		)
		if realGOPATH != "" {
			env = append(env, "GOPATH="+realGOPATH)
		}
		return env
	}

	var list []compiler

	// 1. Official Go
	if goBin, err := exec.LookPath("go"); err == nil {
		ver := cmdLine(goBin, "version")
		list = append(list, compiler{
			Name:    "go",
			Version: ver,
			Build: func(ctx context.Context, pkgDir, outBin, cacheDir, homeDir string) error {
				cmd := exec.CommandContext(ctx, goBin, "build", "-ldflags=-s -w", "-o", outBin, ".")
				cmd.Dir = pkgDir
				cmd.Env = baseEnv(cacheDir, homeDir)
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%v: %s", err, trimErr(out))
				}
				return nil
			},
		})
	}

	// 2. llgo (check PATH and ~/go/bin/llgo)
	llgoBin, err := exec.LookPath("llgo")
	if err != nil {
		cand := filepath.Join(os.Getenv("HOME"), "go", "bin", "llgo")
		if _, stErr := os.Stat(cand); stErr == nil {
			llgoBin = cand
		}
	}
	if llgoBin != "" {
		ver := cmdLine(llgoBin, "version")
		list = append(list, compiler{
			Name:    "llgo",
			Version: ver,
			Build: func(ctx context.Context, pkgDir, outBin, cacheDir, homeDir string) error {
				cmd := exec.CommandContext(ctx, llgoBin, "build", "-o", outBin, ".")
				cmd.Dir = pkgDir
				env := baseEnv(cacheDir, homeDir)
				// Prefer healthy lld@22 when available (avoids broken Homebrew lld@23/z3 mismatch).
				if _, stErr := os.Stat("/opt/homebrew/opt/lld@22/bin/ld64.lld"); stErr == nil {
					env = prependPath(env, "/opt/homebrew/opt/lld@22/bin")
				}
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%v: %s", err, trimErr(out))
				}
				return nil
			},
		})
	}

	// 2b. llgo PR #3254 (pure-Go core, .llgotypes incremental cache, ssaopt & SSA-level CGU sharding)
	if llgo3220Bin != "" {
		if _, stErr := os.Stat(llgo3220Bin); stErr == nil {
			ver := cmdLine(llgo3220Bin, "version")
			list = append(list, compiler{
				Name:    "llgo-3254",
				Version: ver,
				Build: func(ctx context.Context, pkgDir, outBin, cacheDir, homeDir string) error {
					cmd := exec.CommandContext(ctx, llgo3220Bin, "build", "-o", outBin, ".")
					cmd.Dir = pkgDir
					env := baseEnv(cacheDir, homeDir)
					if llgo3220Root != "" {
						env = setEnv(env, "LLGO_ROOT", llgo3220Root)
					}
					if _, stErr := os.Stat("/opt/homebrew/opt/llvm@22/bin/clang++"); stErr == nil {
						env = prependPath(env, "/opt/homebrew/opt/llvm@22/bin")
					}
					if _, stErr := os.Stat("/opt/homebrew/opt/lld@22/bin/ld64.lld"); stErr == nil {
						env = prependPath(env, "/opt/homebrew/opt/lld@22/bin")
					}
					cmd.Env = env
					if out, err := cmd.CombinedOutput(); err != nil {
						return fmt.Errorf("%v: %s", err, trimErr(out))
					}
					return nil
				},
			})
		}
	}

	// 3. tinygo
	if tgBin, err := exec.LookPath("tinygo"); err == nil {
		ver := cmdLine(tgBin, "version")
		list = append(list, compiler{
			Name:    "tinygo",
			Version: ver,
			Build: func(ctx context.Context, pkgDir, outBin, cacheDir, homeDir string) error {
				cmd := exec.CommandContext(ctx, tgBin, "build", "-no-debug", "-o", outBin, ".")
				cmd.Dir = pkgDir
				env := baseEnv(cacheDir, homeDir)
				// TinyGo 0.39 supports Go 1.19-1.25; use go@1.25 when installed alongside newer host Go.
				if _, stErr := os.Stat("/opt/homebrew/opt/go@1.25/bin/go"); stErr == nil {
					env = prependPath(env, "/opt/homebrew/opt/go@1.25/bin")
					env = setEnv(env, "GOROOT", "/opt/homebrew/opt/go@1.25/libexec")
				}
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%v: %s", err, trimErr(out))
				}
				return nil
			},
		})
	}

	// 4. marmot (auto-detected via marmotRoot/build/bin/marmot or PATH)
	mBin, _ := exec.LookPath("marmot")
	if mBin == "" && marmotRoot != "" {
		cand := filepath.Join(marmotRoot, "build", "bin", "marmot")
		if _, stErr := os.Stat(cand); stErr == nil {
			mBin = cand
		}
	}
	if mBin != "" {
		ver := cmdLine(mBin, "version")
		mRoot := marmotRoot
		if mRoot == "" {
			// Default marmot root is three levels above build/bin/marmot.
			if realBin, err := filepath.EvalSymlinks(mBin); err == nil {
				mRoot = filepath.Dir(filepath.Dir(filepath.Dir(realBin)))
			}
		}
		list = append(list, compiler{
			Name:    "marmot",
			Version: ver,
			PrepareCold: func() {
				// marmot stores its build cache under $MARMOT_ROOT/build/cache
				// rather than $GOCACHE/$XDG_CACHE_HOME; wipe it before each
				// cold build so cold timings are apples-to-apples empty-cache.
				if mRoot != "" {
					_ = os.RemoveAll(filepath.Join(mRoot, "build", "cache"))
				}
			},
			Build: func(ctx context.Context, pkgDir, outBin, cacheDir, homeDir string) error {
				cmd := exec.CommandContext(ctx, mBin, "build", "-o", outBin, ".")
				cmd.Dir = pkgDir
				env := baseEnv(cacheDir, homeDir)
				if mRoot != "" {
					env = setEnv(env, "MARMOT_ROOT", mRoot)
				}
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%v: %s", err, trimErr(out))
				}
				return nil
			},
		})
	}

	// 5. llgo2 (-O2 and -Oz) — build CLI binary once from llgo2Root/cmd.
	llgo2Bin := filepath.Join(tmpRoot, "llgo2")
	buildCLI := exec.Command("go", "build", "-o", llgo2Bin, "./llgo2")
	buildCLI.Dir = filepath.Join(llgo2Root, "cmd")
	if out, err := buildCLI.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build llgo2 CLI: %v\n%s\n", err, string(out))
		os.Exit(1)
	}
	for _, opt := range []struct {
		name string
		flag string
		lto  bool
	}{
		{"llgo2-O2", "2", false},
		{"llgo2-O3-lto", "3", true},
		{"llgo2-Oz", "z", false},
	} {
		optFlag := opt.flag
		useLTO := opt.lto
		ver := "llgo2 (LLVM 22, -O" + optFlag + ")"
		if useLTO {
			ver = "llgo2 (LLVM 22, -O" + optFlag + " -lto)"
		}
		list = append(list, compiler{
			Name:    opt.name,
			Version: ver,
			Build: func(ctx context.Context, pkgDir, outBin, cacheDir, homeDir string) error {
				args := []string{"build", "-O", optFlag}
				if useLTO {
					args = append(args, "-lto")
				}
				args = append(args, "-o", outBin, ".")
				cmd := exec.CommandContext(ctx, llgo2Bin, args...)
				cmd.Dir = pkgDir
				cmd.Env = baseEnv(cacheDir, homeDir)
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%v: %s", err, trimErr(out))
				}
				return nil
			},
		})
	}
	return list
}

func runBuildBench(c compiler, w workload, tmpRoot string, refOut *string) buildMetric {
	m := buildMetric{Compiler: c.Name, Workload: w.Name}
	workDir := filepath.Join(tmpRoot, "build_"+c.Name+"_"+w.Name)
	pkgDir := filepath.Join(workDir, "app")
	cacheDir := filepath.Join(workDir, "cache")
	homeDir := filepath.Join(workDir, "home")
	_ = os.MkdirAll(pkgDir, 0o755)
	_ = os.MkdirAll(cacheDir, 0o755)
	_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
	_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module benchapp\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(w.Src), 0o644)

	outBin := filepath.Join(workDir, "prog")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Cold build (fresh empty cache)
	if c.PrepareCold != nil {
		c.PrepareCold()
	}
	t0 := time.Now()
	if err := c.Build(ctx, pkgDir, outBin, cacheDir, homeDir); err != nil {
		m.Err = err.Error()
		return m
	}
	m.ColdMs = float64(time.Since(t0).Microseconds()) / 1000.0

	// Verify output against reference (`go`).
	runOut, err := exec.CommandContext(ctx, outBin).CombinedOutput()
	if err != nil {
		m.Err = fmt.Sprintf("run failed: %v", err)
		return m
	}
	if *refOut == "" {
		*refOut = string(runOut)
	} else if string(runOut) != *refOut {
		m.Err = fmt.Sprintf("output mismatch: got %q want %q", string(runOut), *refOut)
		return m
	}

	// Stripped size
	stripped := outBin + ".stripped"
	if data, err := os.ReadFile(outBin); err == nil {
		_ = os.WriteFile(stripped, data, 0o755)
		_ = exec.Command("strip", stripped).Run()
		if st, err := os.Stat(stripped); err == nil {
			m.StrippedSize = st.Size()
		}
	}

	// Warm incremental build: edit `const buildRev = 1` -> `const buildRev = 2`, then `3`, take median.
	var warmSamples []float64
	for rev := 2; rev <= 3; rev++ {
		edited := strings.Replace(w.Src, "const buildRev = 1", fmt.Sprintf("const buildRev = %d", rev), 1)
		_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(edited), 0o644)
		t1 := time.Now()
		if err := c.Build(ctx, pkgDir, outBin, cacheDir, homeDir); err != nil {
			m.Err = "warm: " + err.Error()
			return m
		}
		warmSamples = append(warmSamples, float64(time.Since(t1).Microseconds())/1000.0)
	}
	sort.Float64s(warmSamples)
	m.WarmMs = warmSamples[len(warmSamples)/2]
	return m
}

func runPerfBench(c compiler, w workload, tmpRoot string, runs int, refOut *string) runMetric {
	m := runMetric{Compiler: c.Name, Workload: w.Name}
	if c.Name == "llgo2-Oz" {
		// Runtime perf uses -O2; skip redundant -Oz entry in runtime table.
		m.Err = "skip"
		return m
	}
	workDir := filepath.Join(tmpRoot, "perf_"+c.Name+"_"+w.Name)
	pkgDir := filepath.Join(workDir, "app")
	cacheDir := filepath.Join(tmpRoot, "shared_perf_cache_"+c.Name)
	homeDir := filepath.Join(tmpRoot, "shared_perf_home_"+c.Name)
	_ = os.MkdirAll(pkgDir, 0o755)
	_ = os.MkdirAll(cacheDir, 0o755)
	_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
	_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module perfapp\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(w.Src), 0o644)

	outBin := filepath.Join(workDir, "prog")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := c.Build(ctx, pkgDir, outBin, cacheDir, homeDir); err != nil {
		m.Err = err.Error()
		return m
	}

	var samples []float64
	for i := 0; i < runs; i++ {
		t0 := time.Now()
		out, err := exec.CommandContext(ctx, outBin).CombinedOutput()
		dt := float64(time.Since(t0).Microseconds()) / 1000.0
		if err != nil {
			m.Err = fmt.Sprintf("run failed: %v", err)
			return m
		}
		if *refOut == "" {
			*refOut = string(out)
		} else if string(out) != *refOut {
			m.Err = fmt.Sprintf("output mismatch: got %q want %q", strings.TrimSpace(string(out)), strings.TrimSpace(*refOut))
			return m
		}
		samples = append(samples, dt)
	}
	sort.Float64s(samples)
	m.MedianMs = samples[len(samples)/2]
	return m
}

func printSizeTable(cs []compiler, ws []workload, res []buildMetric) {
	fmt.Println("## 1. Stripped Binary Size (KB)")
	fmt.Print("| Workload |")
	for _, c := range cs {
		fmt.Printf(" %s |", c.Name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range cs {
		fmt.Print("---:|")
	}
	fmt.Println()
	byKey := make(map[string]buildMetric)
	for _, r := range res {
		byKey[r.Compiler+":"+r.Workload] = r
	}
	for _, w := range ws {
		fmt.Printf("| `%s` |", w.Name)
		for _, c := range cs {
			m := byKey[c.Name+":"+w.Name]
			if m.Err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %.1f KB |", float64(m.StrippedSize)/1024.0)
			}
		}
		fmt.Println()
	}
	fmt.Println()
}

func printColdBuildTable(cs []compiler, ws []workload, res []buildMetric) {
	fmt.Println("## 2. Cold Build Time (ms, empty cache)")
	fmt.Print("| Workload |")
	for _, c := range cs {
		fmt.Printf(" %s |", c.Name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range cs {
		fmt.Print("---:|")
	}
	fmt.Println()
	byKey := make(map[string]buildMetric)
	for _, r := range res {
		byKey[r.Compiler+":"+r.Workload] = r
	}
	for _, w := range ws {
		fmt.Printf("| `%s` |", w.Name)
		for _, c := range cs {
			m := byKey[c.Name+":"+w.Name]
			if m.Err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %.0f ms |", m.ColdMs)
			}
		}
		fmt.Println()
	}
	fmt.Println()
}

func printWarmBuildTable(cs []compiler, ws []workload, res []buildMetric) {
	fmt.Println("## 3. Warm Incremental Build Time (ms, single-file edit)")
	fmt.Print("| Workload |")
	for _, c := range cs {
		fmt.Printf(" %s |", c.Name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range cs {
		fmt.Print("---:|")
	}
	fmt.Println()
	byKey := make(map[string]buildMetric)
	for _, r := range res {
		byKey[r.Compiler+":"+r.Workload] = r
	}
	for _, w := range ws {
		fmt.Printf("| `%s` |", w.Name)
		for _, c := range cs {
			m := byKey[c.Name+":"+w.Name]
			if m.Err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %.0f ms |", m.WarmMs)
			}
		}
		fmt.Println()
	}
	fmt.Println()
}

func printRuntimeTable(cs []compiler, ws []workload, res []runMetric) {
	var perfCS []compiler
	for _, c := range cs {
		if c.Name != "llgo2-Oz" {
			perfCS = append(perfCS, c)
		}
	}
	fmt.Println("## 4. Runtime Performance (ms, median of runs)")
	fmt.Print("| Workload |")
	for _, c := range perfCS {
		fmt.Printf(" %s |", c.Name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range perfCS {
		fmt.Print("---:|")
	}
	fmt.Println()
	byKey := make(map[string]runMetric)
	for _, r := range res {
		byKey[r.Compiler+":"+r.Workload] = r
	}
	for _, w := range ws {
		fmt.Printf("| `%s` |", w.Name)
		for _, c := range perfCS {
			m := byKey[c.Name+":"+w.Name]
			if m.Err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %.1f ms |", m.MedianMs)
			}
		}
		fmt.Println()
	}
	fmt.Println()
	// Also print any non-skip error notes for transparency.
	var notes []string
	for _, r := range res {
		if r.Err != "" && r.Err != "skip" {
			notes = append(notes, fmt.Sprintf("- runtime `%s` / `%s`: %s", r.Compiler, r.Workload, r.Err))
		}
	}
	if len(notes) > 0 {
		fmt.Println("### Notes")
		for _, n := range notes {
			fmt.Println(n)
		}
	}
}

func cmdLine(bin string, args ...string) string {
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		return bin
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[len(lines)-1])
	}
	return bin
}

func prependPath(env []string, dir string) []string {
	out := make([]string, 0, len(env))
	found := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			out = append(out, "PATH="+dir+string(os.PathListSeparator)+strings.TrimPrefix(kv, "PATH="))
			found = true
			continue
		}
		out = append(out, kv)
	}
	if !found {
		out = append(out, "PATH="+dir)
	}
	return out
}

func setEnv(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+val)
}

func trimErr(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return strings.ReplaceAll(s, "\n", " | ")
}
