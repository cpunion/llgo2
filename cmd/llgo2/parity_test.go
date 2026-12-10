package main

import (
	"archive/zip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLLGoParitySubcommandsAndFlags(t *testing.T) {
	bin, rootDir := buildTestLLGo2Binary(t)
	cacheDir := sharedCLICacheDir(t)

	// 1. `llgo2 bug -n` prints structured Markdown report without browser.
	out, err := runCLI(t, bin, rootDir, rootDir, nil, "bug", "-n")
	if err != nil {
		t.Fatalf("bug -n failed: %v\n%s", err, out)
	}
	for _, want := range []string{"### LLGo2 Version", "### Go Version", "### LLVM Version", "GOOS="} {
		if !strings.Contains(out, want) {
			t.Fatalf("bug -n missing %q in:\n%s", want, out)
		}
	}

	// 2. `llgo2 version -v` prints llgo2 version (not delegated to go).
	out, err = runCLI(t, bin, rootDir, rootDir, nil, "version", "-v")
	if err != nil || !strings.Contains(out, "llgo2 version go1.27") {
		t.Fatalf("version -v unexpected: err=%v out=%q", err, out)
	}

	// 3. `llgo2 env -target wasi -json` exposes LLGO_TARGET_* vars; `-w LLGO_ROOT=x` is rejected.
	out, err = runCLI(t, bin, rootDir, rootDir, nil, "env", "-target", "wasi", "-json")
	if err != nil {
		t.Fatalf("env -target wasi -json failed: %v\n%s", err, out)
	}
	var envObj map[string]string
	if err := json.Unmarshal([]byte(out), &envObj); err != nil {
		t.Fatalf("invalid env json: %v\n%s", err, out)
	}
	if envObj["LLGO_TARGET"] != "wasi" || envObj["LLGO_TARGET_GOOS"] != "wasip1" || envObj["LLGO_TARGET_GOARCH"] != "wasm" {
		t.Fatalf("unexpected target env: %+v", envObj)
	}
	out, err = runCLI(t, bin, rootDir, rootDir, nil, "env", "-w", "LLGO_ROOT=/tmp/bad")
	if err == nil || !strings.Contains(out, "read-only") {
		t.Fatalf("expected env -w LLGO_ROOT rejection, got err=%v out=%q", err, out)
	}

	// 4. `llgo2 tool compile -V` and `llgo2 tool symbolize`.
	out, err = runCLI(t, bin, rootDir, rootDir, nil, "tool", "compile", "-V")
	if err != nil || !strings.Contains(out, "compile version llgo2") {
		t.Fatalf("tool compile -V failed: err=%v out=%q", err, out)
	}
	wasmDir := t.TempDir()
	wasmFile := filepath.Join(wasmDir, "demo.wasm")
	if err := os.WriteFile(wasmFile, []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}, 0o644); err != nil {
		t.Fatal(err)
	}
	sidecar := `{"locations":{"42":{"func":"main.boom","file":"/app/main.go","line":19,"pc":4096}}}`
	if err := os.WriteFile(wasmFile+".pclntab", []byte(sidecar), 0o644); err != nil {
		t.Fatal(err)
	}
	symCmd := exec.Command(bin, "tool", "symbolize", wasmFile)
	symCmd.Stdin = strings.NewReader("??? [pc=0x1000] [llgo-location=42]()\n\t???:0\n")
	symOut, err := symCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("tool symbolize failed: %v\n%s", err, string(symOut))
	}
	if !strings.Contains(string(symOut), "main.boom()") || !strings.Contains(string(symOut), "/app/main.go:19") {
		t.Fatalf("unexpected symbolize output:\n%s", string(symOut))
	}

	// 5. Build with -O2, -size -size-format=json, -debug-trace, -ldflags="-s -w".
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/parity\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := `package main
import (
	"fmt"
	"os"
)
var tag = "default"
func main() {
	fmt.Printf("tag=%s goflags=%q\n", tag, os.Getenv("GOFLAGS"))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	outBin := filepath.Join(modDir, "app"+func() string {
		if runtime.GOOS == "windows" {
			return ".exe"
		}
		return ""
	}())
	tracePath := filepath.Join(modDir, "trace.json")
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir},
		"build", "-O2", "-size", "-size-format=json", "-debug-trace="+tracePath,
		`-ldflags=-s -w -X main.tag=custom`, "-o", outBin, ".")
	if err != nil {
		t.Fatalf("build -O2 -size -debug-trace failed: %v\n%s", err, out)
	}
	var sz sizeReport
	if err := json.Unmarshal([]byte(out), &sz); err != nil || sz.Total == 0 {
		t.Fatalf("invalid -size json output: err=%v rep=%+v raw=%q", err, sz, out)
	}
	traceBytes, err := os.ReadFile(tracePath)
	if err != nil || !strings.Contains(string(traceBytes), "traceEvents") {
		t.Fatalf("expected valid debug trace file, err=%v content=%q", err, string(traceBytes))
	}
	runOut, err := exec.Command(outBin).CombinedOutput()
	if err != nil || !strings.Contains(string(runOut), `tag=custom`) {
		t.Fatalf("built binary output mismatch: err=%v out=%q", err, string(runOut))
	}

	// 6. `llgo2 cmptest` against reference `go` AND `-gen` -> `llgo.expect`.
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir}, "cmptest", "-O1", ".")
	if err != nil {
		t.Fatalf("cmptest against go reference failed: %v\n%s", err, out)
	}
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir}, "cmptest", "-gen", ".")
	if err != nil {
		t.Fatalf("cmptest -gen failed: %v\n%s", err, out)
	}
	expectBytes, err := os.ReadFile(filepath.Join(modDir, "llgo.expect"))
	if err != nil || !strings.Contains(string(expectBytes), "#stdout\ntag=default") || !strings.Contains(string(expectBytes), "#exit 0") {
		t.Fatalf("unexpected llgo.expect: err=%v content=%q", err, string(expectBytes))
	}
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir}, "cmptest", ".")
	if err != nil {
		t.Fatalf("cmptest against llgo.expect failed: %v\n%s", err, out)
	}
	// Regenerating existing llgo.expect must fail.
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir}, "cmptest", "-gen", ".")
	if err == nil || !strings.Contains(out, "already exists") {
		t.Fatalf("expected cmptest -gen to refuse overwrite, got err=%v out=%q", err, out)
	}

	// 7. GOFLAGS does not leak into child program environment on `llgo2 run`.
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir, "GOFLAGS=-O1"}, "run", ".")
	if err != nil || !strings.Contains(out, `goflags=""`) {
		t.Fatalf("expected GOFLAGS stripped from child run env, err=%v out=%q", err, out)
	}

	// 8. `llgo2 test` full flag parity: interspersed flags, -test.* aliases, -skip, -list, -json, -args, -buildmode + -c.
	testDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(testDir, "go.mod"), []byte("module example.com/tparity\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	testSrc := `package tparity
import "testing"
func TestAlpha(t *testing.T) {}
func TestBeta(t *testing.T)  {}
func FuzzEcho(f *testing.F) {
	f.Add(1, 2)
	f.Fuzz(func(t *testing.T, a, b int) {
		if a+b != b+a {
			t.Fatalf("mismatch %d %d", a, b)
		}
	})
}
`
	if err := os.WriteFile(filepath.Join(testDir, "p_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = runCLI(t, bin, rootDir, testDir, []string{"LLGO2_CACHE=" + cacheDir},
		"test", ".", "-v", "-run=Test", "-skip=TestBeta", "-count=2", "-failfast", "-shuffle=1", "-fullpath")
	if err != nil {
		t.Fatalf("llgo2 test interspersed flags failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "TestAlpha") || strings.Contains(out, "TestBeta") {
		t.Fatalf("expected only TestAlpha to run, got:\n%s", out)
	}
	out, err = runCLI(t, bin, rootDir, testDir, []string{"LLGO2_CACHE=" + cacheDir}, "test", "-json", "-run=TestAlpha", ".")
	if err != nil || !strings.Contains(out, `"Action":"pass"`) {
		t.Fatalf("llgo2 test -json failed: err=%v out=%q", err, out)
	}
	out, err = runCLI(t, bin, rootDir, testDir, []string{"LLGO2_CACHE=" + cacheDir}, "test", "-list=Test", ".")
	if err != nil || !strings.Contains(out, "TestAlpha") || !strings.Contains(out, "TestBeta") {
		t.Fatalf("llgo2 test -list failed: err=%v out=%q", err, out)
	}

	// 8b. Wave 4 `llgo2 test` flags: -cpu, -vet=off, -blockprofile, -mutexprofile, -trace.
	profDir := t.TempDir()
	out, err = runCLI(t, bin, rootDir, testDir, []string{"LLGO2_CACHE=" + cacheDir},
		"test", "-cpu=1,2", "-vet=off",
		"-blockprofile="+filepath.Join(profDir, "blk.prof"),
		"-mutexprofile="+filepath.Join(profDir, "mtx.prof"),
		"-trace="+filepath.Join(profDir, "tr.out"),
		"-run=TestAlpha", ".")
	if err != nil {
		t.Fatalf("llgo2 test Wave 4 flags (-cpu/-vet/-blockprofile/-mutexprofile/-trace) failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "PASS") {
		t.Fatalf("expected PASS with Wave 4 test flags, got:\n%s", out)
	}
	if runtime.GOOS != "windows" {
		out, err = runCLI(t, bin, rootDir, testDir, []string{"LLGO2_CACHE=" + cacheDir},
			"test", "-fuzz=FuzzEcho", "-fuzztime=10x", "-parallel=2", ".")
		if err != nil || !strings.Contains(out, "PASS") {
			t.Fatalf("llgo2 test -fuzz failed: err=%v\n%s", err, out)
		}
	}

	// 9. Early rejection contracts (CLI & GOFLAGS).
	rejectCases := [][]string{
		{"build", "-O1", "-O2", "."},
		{"build", "-race", "-asan", "."},
		{"build", "-lto-pass-plugin=/tmp/p.so", "."},
		{"build", "-msan", "."},
		{"build", "-gcflags=-live", "."},
		{"run", "example.com/pkg@v1.0.0"},
		{"run", "p_test.go"},
		{"install", "example.com/pkg@v1.0.0"},
		{"test", "-memprofilerate=2", "."},
		{"test", "-buildmode=c-archive", "."},
		{"clean", "./does-not-exist"},
	}
	for _, args := range rejectCases {
		out, err = runCLI(t, bin, rootDir, testDir, []string{"LLGO2_CACHE=" + cacheDir}, args...)
		if err == nil {
			t.Fatalf("expected rejection for %v, but succeeded:\n%s", args, out)
		}
	}

	// 10. Recursion guard: symlinking/copying llgo2 as `go` first in PATH still resolves real `go`.
	if runtime.GOOS != "windows" {
		fakeBinDir := t.TempDir()
		if err := os.Symlink(bin, filepath.Join(fakeBinDir, "go")); err != nil {
			t.Fatal(err)
		}
		out, err = runCLI(t, bin, rootDir, modDir, []string{"PATH=" + fakeBinDir + string(os.PathListSeparator) + os.Getenv("PATH")},
			"list", "-f", "{{.ImportPath}}", ".")
		if err != nil || strings.TrimSpace(out) != "example.com/parity" {
			t.Fatalf("recursion guard list failed: err=%v out=%q", err, out)
		}
	}

	// 11. Wave B: bundled targets/*.json, monitor -h (without go in PATH on POSIX), pico UF2 & nrf52840 DFU .zip.
	var monitorEnv []string
	if runtime.GOOS != "windows" {
		// On Windows, clearing PATH breaks DLL resolution (0xc0000135) for libLLVM-22.dll.
		monitorEnv = []string{"PATH="}
	}
	out, err = runCLI(t, bin, rootDir, modDir, monitorEnv, "monitor", "-h")
	if err != nil || !strings.Contains(out, "-baudrate") || !strings.Contains(out, "-port") {
		t.Fatalf("monitor -h failed: err=%v out=%q", err, out)
	}
	out, err = runCLI(t, bin, rootDir, rootDir, nil, "env", "-target", "pico", "-json")
	if err != nil {
		t.Fatalf("env -target pico -json failed: %v\n%s", err, out)
	}
	var picoEnv map[string]string
	if err := json.Unmarshal([]byte(out), &picoEnv); err != nil {
		t.Fatalf("invalid env -target pico JSON: %v\n%s", err, out)
	}
	if picoEnv["LLGO_TARGET_FLASH_METHOD"] != "msd" || picoEnv["LLGO_TARGET_UF2_FAMILY_ID"] != "0xe48bff56" {
		t.Fatalf("unexpected pico target env: flash=%q uf2=%q", picoEnv["LLGO_TARGET_FLASH_METHOD"], picoEnv["LLGO_TARGET_UF2_FAMILY_ID"])
	}
	out, err = runCLI(t, bin, rootDir, rootDir, nil, "env", "-target", "wasi", "-json")
	if err != nil {
		t.Fatalf("env -target wasi -json failed: %v\n%s", err, out)
	}
	var wasiEnv map[string]string
	if err := json.Unmarshal([]byte(out), &wasiEnv); err != nil {
		t.Fatalf("invalid env -target wasi JSON: %v\n%s", err, out)
	}
	if wasiEnv["LLGO_TARGET_WASM_PROFILE"] != "w32" || wasiEnv["LLGO_TARGET_WASM_PROVIDER"] != "wasi" {
		t.Fatalf("unexpected wasi target env: profile=%q provider=%q", wasiEnv["LLGO_TARGET_WASM_PROFILE"], wasiEnv["LLGO_TARGET_WASM_PROVIDER"])
	}

	emptyDir := filepath.Join(rootDir, "_demo", "embed", "targetsbuild", "empty")
	if _, statErr := os.Stat(emptyDir); statErr == nil {
		picoUF2 := filepath.Join(t.TempDir(), "empty.uf2")
		if out, err = runCLI(t, bin, rootDir, emptyDir, []string{"LLGO2_CACHE=" + cacheDir},
			"build", "-target", "pico", "-ouf2", "-o", picoUF2, "."); err != nil {
			t.Fatalf("build -target pico -ouf2 failed: %v\n%s", err, out)
		}
		uf2Data, rerr := os.ReadFile(picoUF2)
		if rerr != nil || len(uf2Data) < 512 || string(uf2Data[:4]) != "UF2\n" {
			t.Fatalf("invalid UF2 output: err=%v len=%d", rerr, len(uf2Data))
		}
		nrfZip := filepath.Join(t.TempDir(), "empty.zip")
		if out, err = runCLI(t, bin, rootDir, emptyDir, []string{"LLGO2_CACHE=" + cacheDir},
			"build", "-target", "feather-nrf52840", "-ozip", "-o", nrfZip, "."); err != nil {
			t.Fatalf("build -target feather-nrf52840 -ozip failed: %v\n%s", err, out)
		}
		zr, zerr := zip.OpenReader(nrfZip)
		if zerr != nil {
			t.Fatalf("open DFU zip failed: %v", zerr)
		}
		defer zr.Close()
		found := map[string]bool{}
		for _, f := range zr.File {
			found[f.Name] = true
		}
		for _, want := range []string{"application.bin", "application.dat", "manifest.json"} {
			if !found[want] {
				t.Fatalf("DFU zip missing %q (got %v)", want, found)
			}
		}
	}

	// 12. Multi-package `llgo2 test -p 2 ./...` unified DAG execution & -failfast.
	multiDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(multiDir, "go.mod"), []byte("module example.com/multidag\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"p1", "p2", "p3"} {
		d := filepath.Join(multiDir, sub)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		src := "package " + sub + "\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n"
		if err := os.WriteFile(filepath.Join(d, sub+"_test.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err = runCLI(t, bin, rootDir, multiDir, []string{"LLGO2_CACHE=" + cacheDir},
		"test", "-O", "2", "-p", "2", "./...")
	if err != nil {
		t.Fatalf("multi-package DAG llgo2 test ./... failed: %v\n%s", err, out)
	}
	for _, want := range []string{"ok  \t./p1\t", "ok  \t./p2\t", "ok  \t./p3\t"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in multi-package output, got:\n%s", want, out)
		}
	}
	// Add a failing package and verify non-zero exit + FAIL summary line.
	badDir := filepath.Join(multiDir, "pbad")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "pbad_test.go"), []byte("package pbad\nimport \"testing\"\nfunc TestBoom(t *testing.T) { t.Fatal(\"boom\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = runCLI(t, bin, rootDir, multiDir, []string{"LLGO2_CACHE=" + cacheDir},
		"test", "-O", "2", "-p", "2", "-failfast", "./pbad", "./p1", "./p2")
	if err == nil {
		t.Fatalf("expected multi-package -failfast to fail, got:\n%s", out)
	}
	if !strings.Contains(out, "FAIL\t./pbad\t") {
		t.Fatalf("expected FAIL line for ./pbad, got:\n%s", out)
	}
}
