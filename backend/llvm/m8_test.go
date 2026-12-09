package llvm_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func buildAndRunM8Package(t *testing.T, files map[string]string, env []string, args ...string) (string, string) {
	t.Helper()
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		p := filepath.Join(pkgDir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := files["go.mod"]; !ok {
		goMod := "module m8test\n\ngo 1.24\n"
		if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte(goMod), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	outBin := filepath.Join(tmp, "app_bin")
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   sharedTestCacheDir(t),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	})
	if err != nil {
		t.Fatalf("llgo2 BuildModule failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, outBin, args...)
	cmd.Env = append(os.Environ(), env...)
	gotBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("llgo2 binary failed: %v\noutput:\n%s", err, string(gotBytes))
	}

	goCmd := exec.Command("go", append([]string{"run", "."}, args...)...)
	goCmd.Dir = pkgDir
	goCmd.Env = append(os.Environ(), env...)
	wantBytes, err := goCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("official go run failed: %v\noutput:\n%s", err, string(wantBytes))
	}
	return string(gotBytes), string(wantBytes)
}

func TestM8ComplexEmbedAndMultiCoreSyncVsGo(t *testing.T) {
	files := map[string]string{
		"hello.txt": "embedded-from-llgo2!",
		"data.bin":  "ABC\x00\x01\x02XYZ",
		"main.go": `package main

import (
	_ "embed"
	"sync"
	"sync/atomic"
)

//go:embed hello.txt
var embeddedStr string

//go:embed data.bin
var embeddedBytes []byte

func main() {
	// 1. complex128 & complex64 arithmetic, real/imag, equality, conversions
	c1 := complex(3.0, 4.0)
	c2 := 1.0 - 2.0i
	sum := c1 + c2
	diff := c1 - c2
	prod := c1 * c2
	quot := complex(10.0, 0.0) / complex(2.0, 0.0)
	neg := -c1
	println("c128:", int(real(sum)), int(imag(sum)), int(real(diff)), int(imag(diff)), int(real(prod)), int(imag(prod)), int(real(quot)), int(imag(quot)), int(real(neg)), int(imag(neg)))
	println("ceq:", c1 == complex(3.0, 4.0), c1 != c2, complex64(c1) == complex(float32(3), float32(4)))

	var f32r float32 = 2.5
	var f32i float32 = -1.5
	c64 := complex(f32r, f32i)
	c64b := c64 + complex(float32(0.5), float32(3.5))
	println("c64:", int(real(c64b)), int(imag(c64b)))

	// 2. //go:embed string & []byte
	println("embed_str:", len(embeddedStr), embeddedStr)
	println("embed_bytes:", len(embeddedBytes), int(embeddedBytes[0]), int(embeddedBytes[3]), int(embeddedBytes[5]), int(embeddedBytes[8]))

	// 3. Real GOROOT sync.Mutex + sync.WaitGroup + sync/atomic under multi-core
	var mu sync.Mutex
	var wg sync.WaitGroup
	var counter int64
	var atomicCounter atomic.Int64
	var once sync.Once
	onceHits := 0

	const workers = 4
	const iters = 200
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				mu.Lock()
				counter++
				mu.Unlock()
				atomicCounter.Add(1)
				once.Do(func() {
					onceHits++
				})
			}
		}()
	}
	wg.Wait()
	println("sync:", counter, atomicCounter.Load(), onceHits)
}
`,
	}

	got, want := buildAndRunM8Package(t, files, []string{"LLGO2_GOMAXPROCS=4"})
	if strings.TrimSpace(got) != strings.TrimSpace(want) {
		t.Fatalf("M8 complex+embed+sync mismatch vs go run:\nGOT:\n%s\nWANT:\n%s", got, want)
	}
	t.Logf("M8 complex64/128 + //go:embed + multi-core real GOROOT sync matched official go run byte-for-byte:\n%s", got)
}

func TestM8RealGOROOTReflectFmtJSONVsGo(t *testing.T) {
	files := map[string]string{
		"main.go": `package main

import (
	"encoding/json"
	"fmt"
	"reflect"
)

type User struct {
	Name  string ` + "`json:\"name\"`" + `
	Age   int    ` + "`json:\"age\"`" + `
	Admin bool   ` + "`json:\"admin\"`" + `
	Tags  []string ` + "`json:\"tags\"`" + `
}

func main() {
	u := User{Name: "Alice", Age: 30, Admin: true, Tags: []string{"go", "llgo2"}}

	// 1. Real GOROOT reflect
	rt := reflect.TypeOf(u)
	rv := reflect.ValueOf(u)
	fmt.Printf("reflect: kind=%v name=%s fields=%d f0=%s:%s f1=%s:%v\n",
		rt.Kind(), rt.Name(), rt.NumField(),
		rt.Field(0).Name, rt.Field(0).Tag.Get("json"),
		rt.Field(1).Name, rv.Field(1).Int())

	// 2. Real GOROOT fmt
	s := fmt.Sprintf("fmt: %s %d %t %.2f %v", u.Name, u.Age, u.Admin, 3.14159, u.Tags)
	fmt.Println(s)

	// 3. Real GOROOT encoding/json Marshal + Unmarshal
	raw, err := json.Marshal(u)
	if err != nil {
		panic(err)
	}
	fmt.Println("json_marshal:", string(raw))

	var u2 User
	if err := json.Unmarshal(raw, &u2); err != nil {
		panic(err)
	}
	fmt.Printf("json_unmarshal: %s %d %t %d %s\n", u2.Name, u2.Age, u2.Admin, len(u2.Tags), u2.Tags[1])
}
`,
	}

	got, want := buildAndRunM8Package(t, files, nil)
	if strings.TrimSpace(got) != strings.TrimSpace(want) {
		t.Fatalf("M8 real GOROOT reflect+fmt+json mismatch vs go run:\nGOT:\n%s\nWANT:\n%s", got, want)
	}
	t.Logf("M8 REAL GOROOT reflect + fmt + encoding/json matched official go run byte-for-byte:\n%s", got)
}

func TestM8RealGOROOTTimeAndOSVsGo(t *testing.T) {
	workDir := t.TempDir()
	files := map[string]string{
		"main.go": `package main

import (
	"fmt"
	"io/fs"
	"os"
	"time"
)

func main() {
	// 1. Real GOROOT time: Date, Format, Now, Sleep, Since
	fixed := time.Date(2026, time.December, 4, 18, 30, 0, 0, time.UTC)
	fmt.Println("date:", fixed.Format(time.RFC3339), fixed.Add(90*time.Minute).Hour())

	t0 := time.Now()
	time.Sleep(15 * time.Millisecond)
	elapsed := time.Since(t0)
	fmt.Println("elapsed_ok:", t0.Year() >= 2025, elapsed >= 10*time.Millisecond && elapsed < 2*time.Second)

	// 2. Real GOROOT os: Args, Getenv/Setenv, WriteFile, ReadFile, Stat, DirFS + io/fs.ReadFile
	fmt.Println("args:", len(os.Args), os.Args[1], os.Args[2])
	fmt.Println("env_in:", os.Getenv("LLGO2_M8_ENV"))
	if err := os.Setenv("LLGO2_M8_SET", "hello-env"); err != nil {
		panic(err)
	}
	fmt.Println("env_set:", os.Getenv("LLGO2_M8_SET"))

	dir := os.Args[3]
	fpath := dir + "/m8_file.txt"
	payload := "llgo2-real-os-syscall-payload\n"
	if err := os.WriteFile(fpath, []byte(payload), 0o644); err != nil {
		panic(err)
	}
	data, err := os.ReadFile(fpath)
	if err != nil {
		panic(err)
	}
	fi, err := os.Stat(fpath)
	if err != nil {
		panic(err)
	}
	fsData, err := fs.ReadFile(os.DirFS(dir), "m8_file.txt")
	if err != nil {
		panic(err)
	}
	fmt.Printf("file: len=%d isdir=%t eq=%t fs_eq=%t content=%q\n",
		fi.Size(), fi.IsDir(), string(data) == payload, string(fsData) == payload, string(data))
}
`,
	}

	got, want := buildAndRunM8Package(t, files, []string{"LLGO2_M8_ENV=from-host"}, "argA", "argB", workDir)
	if strings.TrimSpace(got) != strings.TrimSpace(want) {
		t.Fatalf("M8 real GOROOT time+os+io/fs mismatch vs go run:\nGOT:\n%s\nWANT:\n%s", got, want)
	}
	t.Logf("M8 REAL GOROOT time + os + syscall + io/fs matched official go run byte-for-byte:\n%s", got)
}

func TestM8DWARFDebugInfoAndLLGo2TestCLI(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// 1. Verify LLVM DIBuilder emits real DWARF metadata in IR and __debug_info / __debug_line in .o
	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath: "dbgdemo",
		Target:  spec,
		Sources: []frontend.SourceFile{{
			Name: "dbgdemo.go",
			Src: `package dbgdemo

func Add(a, b int) int {
	sum := a + b
	return sum
}
`,
		}},
		Backend: be,
		Opts: backend.Options{
			OptLevel:   backend.OptO0,
			EmitIR:     true,
			EmitObject: true,
			DebugInfo:  true,
		},
	})
	if err != nil {
		t.Fatalf("CompilePackage with DebugInfo failed: %v", err)
	}
	for _, wantMeta := range []string{"!DICompileUnit", "!DISubprogram", "!DILocation"} {
		if !strings.Contains(res.IR, wantMeta) {
			t.Fatalf("expected DWARF metadata %q in IR with -g", wantMeta)
		}
	}
	if !bytes.Contains(res.Object, []byte("debug_info")) || !bytes.Contains(res.Object, []byte("debug_line")) {
		t.Fatalf("expected DWARF debug_info & debug_line sections in compiled .o (size=%d)", len(res.Object))
	}
	t.Logf("M8 DWARF -g verified: IR has !DICompileUnit/!DISubprogram/!DILocation, .o (%d B) contains debug_info + debug_line", len(res.Object))

	// 2. Verify `llgo2 test` (driver.TestModule) with passing + subtests + failing test detection
	cacheDir := sharedTestCacheDir(t)
	passDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(passDir, "go.mod"), []byte("module calc\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(passDir, "calc.go"), []byte(`package calc

func add(a, b int) int { return a + b }
func Mul(a, b int) int { return a * b }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(passDir, "calc_test.go"), []byte(`package calc

import (
	"os"
	"testing"
)

func TestAddAndMul(t *testing.T) {
	if got := add(19, 23); got != 42 {
		t.Fatalf("add(19, 23) = %d, want 42", got)
	}
	t.Run("mul", func(t *testing.T) {
		if got := Mul(6, 7); got != 42 {
			t.Errorf("Mul(6, 7) = %d, want 42", got)
		}
	})
}

func TestEnvCleanup(t *testing.T) {
	t.Setenv("LLGO2_TEST_KEY", "ok")
	if got := os.Getenv("LLGO2_TEST_KEY"); got != "ok" {
		t.Fatalf("env = %q, want ok", got)
	}
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	tRes, err := driver.TestModule(driver.TestModuleRequest{
		PkgDir:   passDir,
		GOROOT:   runtime.GOROOT(),
		Target:   spec,
		Backend:  be,
		Opts:     backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir: cacheDir,
		RuntimeC: runtimeCPath(t),
	})
	if err != nil {
		t.Fatalf("TestModule (pass) failed: %v", err)
	}
	if tRes.ExitCode != 0 || !strings.Contains(tRes.Output, "--- PASS: TestAddAndMul") ||
		!strings.Contains(tRes.Output, "--- PASS: TestAddAndMul/mul") ||
		!strings.Contains(tRes.Output, "--- PASS: TestEnvCleanup") ||
		!strings.Contains(tRes.Output, "PASS") {
		t.Fatalf("unexpected passing test output (exit=%d):\n%s", tRes.ExitCode, tRes.Output)
	}
	t.Logf("M8 llgo2 test (passing suite) output:\n%s", tRes.Output)

	// Negative test: verify t.Fatalf fails cleanly with ExitCode == 1.
	failDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(failDir, "fail_test.go"), []byte(`package faildemo

import "testing"

func TestExpectedFailure(t *testing.T) {
	t.Fatalf("boom: %d != %d", 1, 2)
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	fRes, err := driver.TestModule(driver.TestModuleRequest{
		PkgDir:   failDir,
		GOROOT:   runtime.GOROOT(),
		Target:   spec,
		Backend:  be,
		Opts:     backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir: cacheDir,
		RuntimeC: runtimeCPath(t),
	})
	if err != nil {
		t.Fatalf("TestModule (fail) error: %v", err)
	}
	if fRes.ExitCode != 1 || !strings.Contains(fRes.Output, "--- FAIL: TestExpectedFailure") ||
		!strings.Contains(fRes.Output, "boom: 1 != 2") {
		t.Fatalf("expected exit=1 and FAIL output, got exit=%d:\n%s", fRes.ExitCode, fRes.Output)
	}
	t.Logf("M8 llgo2 test (failing suite) output:\n%s", fRes.Output)
}
